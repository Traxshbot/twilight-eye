"""Thin AsyncOpenAI wrapper supporting OpenAI and Ollama-compatible endpoints."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Mapping, Sequence

from openai import AsyncOpenAI
from pydantic import ValidationError

from twilight.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

JsonValidator = Callable[[dict[str, Any]], Any]


class LLMError(RuntimeError):
    """Raised when the configured LLM endpoint fails or returns invalid JSON."""


class LLMClient:
    """OpenAI-compatible chat client.

    Works with hosted OpenAI, vLLM/LM Studio gateways and Ollama's ``/v1``
    compatibility endpoint.  JSON mode is requested when supported and the
    response parser is tolerant of fenced code blocks.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: AsyncOpenAI | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._client = client
        self._owns_client = client is None

    @property
    def client(self) -> AsyncOpenAI:
        if self._client is None:
            self._client = AsyncOpenAI(
                base_url=self.settings.llm_api_base,
                api_key=self.settings.llm_api_key or "ollama",
                timeout=self.settings.llm_timeout,
                max_retries=1,
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.close()
            self._client = None

    async def chat(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        json_mode: bool = False,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        kwargs: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": [dict(message) for message in messages],
            "temperature": (
                self.settings.llm_temperature if temperature is None else temperature
            ),
            "max_tokens": max_tokens or self.settings.llm_max_tokens,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        try:
            completion = await self.client.chat.completions.create(**kwargs)
        except Exception as exc:  # noqa: BLE001
            # Some Ollama versions reject response_format; retry only for that
            # specific incompatibility.  Connection failures must not double the
            # timeout budget.
            message = str(exc).lower()
            unsupported_json_mode = (
                json_mode
                and ("response_format" in message or "json mode" in message or "json_object" in message)
            )
            if not unsupported_json_mode:
                raise LLMError(f"LLM request failed: {type(exc).__name__}: {exc}") from exc
            kwargs.pop("response_format", None)
            try:
                completion = await self.client.chat.completions.create(**kwargs)
            except Exception as retry_exc:  # noqa: BLE001
                raise LLMError(
                    f"LLM request failed: {type(retry_exc).__name__}: {retry_exc}"
                ) from retry_exc
        if not completion.choices:
            raise LLMError("LLM returned no choices")
        choice = completion.choices[0]
        message = choice.message
        # DeepSeek V4.1 may return reasoning_content while thinking.  The JSON
        # contract is carried exclusively by message.content.
        content = message.content if message is not None else None
        if isinstance(content, list):
            content = "".join(
                str(item.get("text") or "")
                for item in content
                if isinstance(item, Mapping)
            )
        if not content:
            raise LLMError("LLM returned an empty response")
        if json_mode and getattr(choice, "finish_reason", None) == "length":
            raise LLMError(
                "LLM JSON response was truncated by max_tokens "
                "(finish_reason=length)"
            )
        return str(content)

    async def chat_json(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        schema: Mapping[str, Any] | str | None = None,
        validator: JsonValidator | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        max_retries: int = 2,
    ) -> Any:
        """Request strict JSON and retry empty or schema-invalid responses.

        DeepSeek V4.1 requires the word ``json`` and the expected schema in the
        prompt.  The contract is enforced here before the first request and a
        corrective message is appended for every retry.
        """

        base_messages = [dict(message) for message in messages]
        contract = _json_contract_message(base_messages, schema)
        if contract:
            base_messages.append({"role": "system", "content": contract})
        effective_tokens = max(4096, max_tokens or self.settings.llm_max_tokens)
        attempts = max(0, int(max_retries)) + 1
        last_error: Exception | None = None
        for attempt in range(attempts):
            request_messages = list(base_messages)
            if last_error is not None:
                request_messages.append(
                    {
                        "role": "user",
                        "content": (
                            "The previous response failed JSON validation: "
                            f"{type(last_error).__name__}: {last_error}. "
                            "Return ONLY a complete valid JSON object matching the schema."
                        ),
                    }
                )
            tokens = min(16_384, effective_tokens * (attempt + 1))
            try:
                raw = await self.chat(
                    request_messages,
                    json_mode=True,
                    temperature=temperature,
                    max_tokens=tokens,
                )
                payload = extract_json(raw)
                if validator is None:
                    return payload
                return validator(payload)
            except (LLMError, ValidationError, ValueError, TypeError) as exc:
                last_error = exc
                logger.warning(
                    "LLM JSON attempt %s/%s failed: %s", attempt + 1, attempts, exc
                )
        raise LLMError(
            f"LLM did not return valid JSON after {attempts} attempts: {last_error}"
        )


def _json_contract_message(
    messages: Sequence[Mapping[str, str]],
    schema: Mapping[str, Any] | str | None,
) -> str:
    combined = "\n".join(str(message.get("content") or "") for message in messages)
    parts: list[str] = []
    if "json" not in combined.lower():
        parts.append("Return ONLY a valid JSON object, with no markdown fences.")
    if schema is not None:
        schema_text = (
            json.dumps(schema, ensure_ascii=False, indent=2)
            if isinstance(schema, Mapping)
            else str(schema)
        )
        parts.append(
            "Reference JSON schema. Every field is required unless explicitly "
            f"optional:\n{schema_text}"
        )
    elif "schema" not in combined.lower():
        parts.append("The response must follow the JSON schema described above.")
    return "\n".join(parts)


def extract_json(raw: str) -> dict[str, Any]:
    """Parse a JSON object from an LLM response, tolerating markdown fences."""

    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise LLMError("LLM response does not contain a JSON object") from None
        try:
            value = json.loads(text[start : end + 1])
        except json.JSONDecodeError as exc:
            raise LLMError(f"invalid JSON from LLM: {exc}") from exc
    if not isinstance(value, dict):
        raise LLMError("LLM response JSON is not an object")
    return value


__all__ = ["LLMClient", "LLMError", "extract_json"]

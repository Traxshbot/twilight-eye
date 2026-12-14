"""Defensive natural-language perimeter query copilot.

The model only proposes a structured filter plan.  Exact counts and records are
then produced by SQLite through ``Repository.filter_perimeter``; the model never
invents asset counts.  All responses are defensive and contain no exploit code.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Literal, Mapping, Sequence

from pydantic import BaseModel, Field, field_validator

from twilight.ai.llm import LLMClient, LLMError
from twilight.core.config import Settings, get_settings
from twilight.core.repository import Repository

logger = logging.getLogger(__name__)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
PORT_RE = re.compile(r"\b(?:port|порт)\s*[:#]?\s*(\d{1,5})\b", re.IGNORECASE)
BARE_PORT_RE = re.compile(r"\b(80|443|3000|5000|8000|8080|8443|8888|9000)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.IGNORECASE)
TRI_RE = re.compile(r"\btri\s*(?:>=|>|≥)\s*(\d+(?:\.\d+)?)", re.IGNORECASE)
EPSS_RE = re.compile(r"\bepss\s*(?:>=|>|≥)\s*(\d+(?:\.\d+)?)\s*%?", re.IGNORECASE)


class ChatFilterCriteria(BaseModel):
    domain_pattern: str | None = None
    asn_or_provider: str | None = None
    ports: list[int] = Field(default_factory=list)
    technologies: list[str] = Field(default_factory=list)
    cve_id: str | None = None
    severities: list[str] = Field(default_factory=list)
    kev_only: bool = False
    confirmed_only: bool = False
    min_tri: float | None = None
    min_epss: float | None = None
    has_posture_issues: bool = False
    reset_all: bool = False

    @field_validator("ports", mode="before")
    @classmethod
    def _ports(cls, value: Any) -> list[int]:
        output: list[int] = []
        for item in value or []:
            try:
                port = int(float(item))
            except (TypeError, ValueError):
                continue
            if 0 < port <= 65535 and port not in output:
                output.append(port)
        return output[:32]

    @field_validator("technologies", "severities", mode="before")
    @classmethod
    def _strings(cls, value: Any) -> list[str]:
        return [str(item).strip().lower() for item in value or [] if str(item).strip()][:30]

    @field_validator("domain_pattern", "asn_or_provider", "cve_id", mode="before")
    @classmethod
    def _optional_text(cls, value: Any) -> str | None:
        text = str(value or "").strip()
        return text or None

    @field_validator("min_tri", mode="before")
    @classmethod
    def _min_tri(cls, value: Any) -> float | None:
        if value in (None, ""):
            return None
        try:
            return round(max(0.0, min(10.0, float(value))), 2)
        except (TypeError, ValueError):
            return None

    @field_validator("min_epss", mode="before")
    @classmethod
    def _min_epss(cls, value: Any) -> float | None:
        if value in (None, ""):
            return None
        try:
            number = float(str(value).replace("%", "").strip())
            if number > 1:
                number /= 100.0
            return round(max(0.0, min(1.0, number)), 4)
        except (TypeError, ValueError):
            return None


class ChatPlan(BaseModel):
    filter_criteria: ChatFilterCriteria = Field(default_factory=ChatFilterCriteria)
    target_view: Literal["keep", "graph", "cve", "osint"] = "keep"


class ChatService:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        repository: Repository,
        llm: LLMClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.repository = repository
        self._llm = llm
        self._owns_llm = llm is None

    @property
    def llm(self) -> LLMClient:
        if self._llm is None:
            self._llm = LLMClient(self.settings)
        return self._llm

    async def close(self) -> None:
        if self._llm is not None and self._owns_llm:
            await self._llm.close()
            self._llm = None

    async def history(self, scan_id: str | None) -> list[dict[str, Any]]:
        return await self.repository.get_chat_messages(scan_id, limit=200)

    async def clear(self, scan_id: str | None) -> int:
        return await self.repository.clear_chat_messages(scan_id)

    async def respond(
        self,
        scan_id: str | None,
        message: str,
        *,
        auto_filter: bool = True,
        current_filters: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        text = str(message or "").strip()
        if not text:
            raise ValueError("message is required")
        summary = await self.repository.get_compact_scan_summary(scan_id)
        if summary is None:
            raise ValueError(f"scan not found: {scan_id}")
        history = await self.repository.get_chat_messages(scan_id, limit=7)
        await self.repository.add_chat_message(scan_id, "user", text[:20_000])
        plan, source = await self._plan(
            summary,
            history,
            text,
            current_filters or {},
        )
        result = await self.repository.filter_perimeter(
            scan_id, plan.filter_criteria.model_dump()
        )
        reply = self._reply(summary, plan, result, source)
        ui_action = {
            "type": "apply_filter",
            "scan_id": str(scan_id or "0"),
            "filter_criteria": plan.filter_criteria.model_dump(),
            "target_view": plan.target_view,
            "matched_counts": result["counts"],
            "matched_node_ids": result["matched_node_ids"],
            "matched_subdomains": result.get("matched_subdomains") or [],
            "auto_apply": bool(auto_filter),
            "reset": bool(plan.filter_criteria.reset_all),
            "source": source,
        }
        saved = await self.repository.add_chat_message(
            scan_id, "assistant", reply, ui_action
        )
        return {
            "reply": reply,
            "ui_action": ui_action,
            "matched_counts": result["counts"],
            "matched_node_ids": result["matched_node_ids"],
            "message": saved,
            "source": source,
        }

    async def _plan(
        self,
        summary: Mapping[str, Any],
        history: Sequence[Mapping[str, Any]],
        message: str,
        current_filters: Mapping[str, Any],
    ) -> tuple[ChatPlan, str]:
        messages: list[dict[str, str]] = [
            {"role": "system", "content": self._system_prompt()},
            *[
                {
                    "role": str(item.get("role") or "user"),
                    "content": str(item.get("content") or "")[:4000],
                }
                for item in history[-8:]
                if item.get("role") in {"user", "assistant"}
            ],
            {
                "role": "user",
                "content": (
                    "CURRENT_ACTIVE_FILTERS_JSON:\n"
                    + json.dumps(dict(current_filters), ensure_ascii=False)
                    + "\n\nCOMPACT_PERIMETER_SUMMARY_JSON:\n"
                    + json.dumps(summary, ensure_ascii=False, separators=(",", ":"))
                    + "\n\nUSER_REQUEST:\n"
                    + message
                ),
            },
        ]
        try:
            parsed = await self.llm.chat_json(
                messages,
                schema=ChatPlan.model_json_schema(),
                validator=ChatPlan.model_validate,
                temperature=0,
                max_tokens=max(4096, self.settings.llm_max_tokens),
                max_retries=2,
            )
            if isinstance(parsed, ChatPlan):
                return parsed, "llm"
            if isinstance(parsed, Mapping):
                return ChatPlan.model_validate(parsed), "llm"
        except (LLMError, ValueError, TypeError) as exc:
            logger.warning("chat filter plan LLM failed: %s", exc)
        return self._rule_based_plan(message, summary, current_filters), "rules"

    def _system_prompt(self) -> str:
        if self.settings.llm_report_language == "ru":
            return (
                "Ты — Defensive Asset & Vulnerability Query Copilot в Twilight Eye. "
                "Твоя задача — превратить запрос оператора в строгий JSON-фильтр. "
                "Разрешено только защитное использование: фильтрация активов, поиск "
                "конфигурационных проблем и приоритизация патчей. Запрещены эксплойты, "
                "PoC, атакующие инструкции. Верни ровно один JSON-объект по схеме; "
                "слово json и эталонная схема обязательны. Не выдумывай числа, активы "
                "или CVE. filter_criteria должен содержать только поля схемы. "
                "target_view: keep | graph | cve | osint."
            )
        return (
            "You are the Defensive Asset & Vulnerability Query Copilot for Twilight Eye. "
            "Convert the operator request into a strict JSON filter. Only defensive use is "
            "allowed: asset filtering, configuration weaknesses and patch prioritization. "
            "Never produce exploits, PoCs or attack instructions. Return exactly one JSON "
            "object matching the schema; the word json and the reference schema are "
            "mandatory. Never invent counts, assets or CVE IDs. target_view is one of "
            "keep | graph | cve | osint."
        )

    def _rule_based_plan(
        self,
        message: str,
        summary: Mapping[str, Any],
        current_filters: Mapping[str, Any],
    ) -> ChatPlan:
        text = message.lower()
        criteria = ChatFilterCriteria()
        if any(word in text for word in ("сброс", "сбрось", "очист", "reset", "clear filter")):
            criteria.reset_all = True
            return ChatPlan(filter_criteria=criteria, target_view="keep")

        allowed = ChatFilterCriteria.model_fields
        for key, value in current_filters.items():
            if key in allowed:
                try:
                    setattr(criteria, key, value)
                except (TypeError, ValueError):
                    continue
        # Normalize the seeded object so values remain valid Pydantic data.
        criteria = ChatFilterCriteria.model_validate(criteria.model_dump())

        if any(word in text for word in ("kev", "cisa", "эксплуатир")):
            criteria.kev_only = True
        if any(
            word in text
            for word in ("подтвержд", "confirmed", "версия подтвержд", "exact version")
        ):
            criteria.confirmed_only = True
        if any(
            word in text
            for word in ("tls", "hsts", "csp", "dns", "posture", "dangling", "сертификат", "заголовк")
        ):
            criteria.has_posture_issues = True

        cve = CVE_RE.search(message)
        if cve:
            criteria.cve_id = cve.group(0).upper()
        severity_map = {
            "critical": ("критич", "critical"),
            "high": ("высок", "high"),
            "medium": ("средн", "medium"),
            "low": ("низк", "low"),
        }
        for severity, words in severity_map.items():
            if any(word in text for word in words):
                criteria.severities.append(severity)
        criteria.severities = list(dict.fromkeys(criteria.severities))

        for match in PORT_RE.finditer(message):
            criteria.ports.append(int(match.group(1)))
        if not criteria.ports:
            for match in BARE_PORT_RE.finditer(message):
                criteria.ports.append(int(match.group(1)))
        criteria.ports = list(dict.fromkeys(criteria.ports))[:32]

        tri_match = TRI_RE.search(message)
        if tri_match:
            criteria.min_tri = float(tri_match.group(1))
        epss_match = EPSS_RE.search(message)
        if epss_match:
            value = float(epss_match.group(1))
            criteria.min_epss = value / 100 if value > 1 or "%" in epss_match.group(0) else value

        tech_values = [
            item.get("product") or item.get("name")
            for item in summary.get("technologies") or []
            if item.get("product") or item.get("name")
        ]
        for value in tech_values:
            label = str(value).lower()
            if label and label in text and label not in criteria.technologies:
                criteria.technologies.append(label)
        for asn in summary.get("asns") or []:
            provider = str(asn.get("provider") or "")
            if provider and provider.lower() in text:
                criteria.asn_or_provider = provider
                break
        for saas in summary.get("saas") or []:
            name = str(saas.get("name") or "")
            if name and name.lower() in text:
                criteria.asn_or_provider = name
                break

        domain = DOMAIN_RE.search(message)
        if domain and not criteria.cve_id:
            criteria.domain_pattern = domain.group(0).lower()

        target_view: Literal["keep", "graph", "cve", "osint"] = "keep"
        if any(word in text for word in ("граф", "graph", "зависимост", "dependency")):
            target_view = "graph"
        elif any(word in text for word in ("cve", "уязвим", "vulnerability", "патч", "patch")):
            target_view = "cve"
        elif any(word in text for word in ("osint", "tls", "hsts", "posture", "dns")):
            target_view = "osint"
        return ChatPlan(filter_criteria=criteria, target_view=target_view)

    def _reply(
        self,
        summary: Mapping[str, Any],
        plan: ChatPlan,
        result: Mapping[str, Any],
        source: str,
    ) -> str:
        counts = result.get("counts") or {}
        subdomains = result.get("subdomains") or []
        cves = result.get("cves") or []
        target = summary.get("target") or ("всей локальной базе" if summary.get("global") else "периметру")
        if self.settings.llm_report_language == "ru":
            if plan.filter_criteria.reset_all:
                prefix = "Фильтры сброшены."
            else:
                prefix = f"Фильтр применён для {target}."
            if not counts.get("matched_nodes"):
                return (
                    f"{prefix} Совпадений нет: субдоменов 0, IP 0, CVE 0. "
                    "Попробуйте снять часть условий или сбросить фильтры."
                )
            names = ", ".join(item.get("name", "") for item in subdomains[:6] if item.get("name"))
            cve_names = ", ".join(item.get("cve_id", "") for item in cves[:5] if item.get("cve_id"))
            parts = [
                f"{prefix} Найдено {counts.get('matched_subdomains', 0)} субдоменов, "
                f"{counts.get('matched_ips', 0)} IP и {counts.get('matched_cves', 0)} CVE.",
                f"Узлов для подсветки: {counts.get('matched_nodes', 0)}.",
            ]
            if names:
                parts.append(f"Топ субдомены: {names}.")
            if cve_names:
                parts.append(f"Приоритетные CVE: {cve_names}.")
            if plan.filter_criteria.has_posture_issues:
                parts.append("Учтены TLS/HSTS/DNS/posture-проблемы.")
            if plan.filter_criteria.kev_only:
                parts.append("Оставлены только записи CISA KEV.")
            if source == "rules":
                parts.append("LLM была недоступна, поэтому применён детерминированный фильтр.")
            return " ".join(parts)
        if plan.filter_criteria.reset_all:
            prefix = "Filters cleared."
        else:
            prefix = f"Filter applied to {target}."
        if not counts.get("matched_nodes"):
            return f"{prefix} No matches: 0 subdomains, 0 IPs, 0 CVEs."
        names = ", ".join(item.get("name", "") for item in subdomains[:6] if item.get("name"))
        cve_names = ", ".join(item.get("cve_id", "") for item in cves[:5] if item.get("cve_id"))
        parts = [
            f"{prefix} Matched {counts.get('matched_subdomains', 0)} subdomains, "
            f"{counts.get('matched_ips', 0)} IPs and {counts.get('matched_cves', 0)} CVEs.",
            f"Highlighted nodes: {counts.get('matched_nodes', 0)}.",
        ]
        if names:
            parts.append(f"Top subdomains: {names}.")
        if cve_names:
            parts.append(f"Priority CVEs: {cve_names}.")
        if plan.filter_criteria.has_posture_issues:
            parts.append("TLS/HSTS/DNS/posture issues were included.")
        if plan.filter_criteria.kev_only:
            parts.append("Only CISA KEV entries are shown.")
        if source == "rules":
            parts.append("The LLM was unavailable, so a deterministic filter was used.")
        return " ".join(parts)


async def chat_reply(
    scan_id: str | None,
    message: str,
    *,
    auto_filter: bool = True,
    current_filters: Mapping[str, Any] | None = None,
    settings: Settings | None = None,
    repository: Repository | None = None,
    llm: LLMClient | None = None,
) -> dict[str, Any]:
    if repository is None:
        raise ValueError("repository is required")
    service = ChatService(settings, repository=repository, llm=llm)
    try:
        return await service.respond(
            scan_id,
            message,
            auto_filter=auto_filter,
            current_filters=current_filters,
        )
    finally:
        await service.close()


__all__ = [
    "ChatFilterCriteria",
    "ChatPlan",
    "ChatService",
    "chat_reply",
]

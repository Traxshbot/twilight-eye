from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import BaseModel, Field

from twilight.ai.forecaster import RiskForecaster
from twilight.ai.llm import LLMClient, LLMError
from twilight.api.app import create_app
from twilight.core.config import Settings
from twilight.core.correlator import correlate_assets
from twilight.core.database import Database
from twilight.core.graph import apply_forecast_paths, build_asset_graph, to_cytoscape
from twilight.core.repository import Repository


def _forecast_payload() -> dict[str, Any]:
    return {
        "overall_forecast": {
            "threat_level": "high_rising",
            "summary": "Риск растёт из-за общей SaaS-зависимости и KEV.",
            "trend_30d": {
                "horizon_days": 30,
                "direction": "rising",
                "probability": 78,
                "summary": "Ожидается рост вероятности эксплуатации.",
            },
            "trend_90d": {
                "horizon_days": 90,
                "direction": "rising",
                "probability": 84,
                "summary": "Без патча и сегментации риск останется высоким.",
            },
        },
        "attack_paths": [
            {
                "id": "path-1",
                "title": "CVE-2024-0001 через публичный nginx",
                "probability": 82,
                "impact_score": 9.8,
                "node_ids": [
                    "domain:example.com",
                    "subdomain:www.example.com",
                    "cve:CVE-2024-0001",
                ],
                "dependency_factors": ["shared IP 203.0.113.10"],
                "mitigation_steps": ["Обновить nginx.", "Ограничить доступ к порту."],
            },
            {
                "id": "path-2",
                "title": "Компрометация общего IP",
                "probability": 61,
                "impact_score": 7.8,
                "node_ids": [
                    "domain:example.com",
                    "subdomain:www.example.com",
                    "ip:203.0.113.10",
                ],
                "dependency_factors": ["shared IP 203.0.113.10"],
                "mitigation_steps": ["Сегментировать хостинг."],
            },
            {
                "id": "path-3",
                "title": "SaaS-концентрация",
                "probability": 55,
                "impact_score": 6.6,
                "node_ids": [
                    "domain:example.com",
                    "subdomain:www.example.com",
                    "saas:cloudflare",
                ],
                "dependency_factors": ["CNAME cloudflare.net"],
                "mitigation_steps": ["Проверить owner SaaS и WAF-политику."],
            },
        ],
        "choke_points_analysis": [
            {
                "node_id": "subdomain:www.example.com",
                "label": "www.example.com",
                "risk_score": 9.8,
                "cascade_impact": "Общий IP и сертификат связывают несколько сервисов.",
                "priority": 1,
                "break_chain_steps": ["Сегментировать IP.", "Обновить сертификат."],
            }
        ],
    }


class FakeLLM:
    def __init__(self, payload: dict[str, Any] | None = None) -> None:
        self.payload = payload or _forecast_payload()
        self.calls: list[list[dict[str, Any]]] = []

    async def chat_json(
        self,
        messages: list[dict[str, str]],
        *,
        validator: Any = None,
        **kwargs: Any,
    ) -> Any:
        self.calls.append(messages)
        if validator is not None:
            return validator(self.payload)
        return self.payload

    async def close(self) -> None:
        return None


class FailingLLM:
    async def chat_json(self, *args: Any, **kwargs: Any) -> Any:
        raise LLMError("empty response")

    async def close(self) -> None:
        return None


class FakeCompletions:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = responses
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=response.get("content"),
                        reasoning_content=response.get("reasoning_content"),
                    ),
                    finish_reason=response.get("finish_reason", "stop"),
                )
            ]
        )


class FakeChat:
    def __init__(self, completions: FakeCompletions) -> None:
        self.completions = completions


class FakeOpenAI:
    def __init__(self, completions: FakeCompletions) -> None:
        self.chat = FakeChat(completions)


def test_correlator_builds_dependency_edges_and_choke_points():
    subdomains = [
        {
            "name": "example.com",
            "dns": {
                "A": ["203.0.113.10"],
                "MX": [{"preference": 1, "exchange": "aspmx.l.google.com"}],
                "SPF": ["v=spf1 include:_spf.google.com ~all"],
                "DMARC": ["v=DMARC1; p=quarantine"],
            },
            "services": [],
        },
        {
            "name": "www.example.com",
            "dns": {
                "A": ["203.0.113.10"],
                "CNAME": ["cdn.cloudflare.net"],
            },
            "services": [
                {
                    "port": 443,
                    "ip": "203.0.113.10",
                    "tls": {
                        "enabled": True,
                        "certificate": {
                            "serial_number": "abc123",
                            "common_name": "www.example.com",
                            "sans": ["www.example.com", "api.example.com"],
                        },
                    },
                }
            ],
            "osint": {"saas": [{"id": "cloudflare", "name": "Cloudflare"}]},
        },
        {
            "name": "api.example.com",
            "dns": {"A": ["203.0.113.10"]},
            "services": [
                {
                    "port": 443,
                    "ip": "203.0.113.10",
                    "tls": {
                        "enabled": True,
                        "certificate": {
                            "serial_number": "abc123",
                            "common_name": "www.example.com",
                            "sans": ["www.example.com", "api.example.com"],
                        },
                    },
                }
            ],
        },
    ]
    ips = [
        {
            "address": "203.0.113.10",
            "osint": {
                "asn": "13335",
                "asn_name": "CLOUDFLARENET",
                "prefix": "203.0.113.0/24",
            },
        }
    ]
    vulnerabilities = [
        {
            "cve_id": "CVE-2024-0001",
            "tri": 9.8,
            "affected": [{"subdomain": "www.example.com"}],
        }
    ]
    result = correlate_assets(
        "example.com",
        subdomains,
        vulnerabilities,
        ips=ips,
        scan_osint={
            "posture": {
                "per_subdomain": {
                    "www.example.com": {
                        "dangling_cnames": [{"cname": "old.cloudflare.net"}],
                        "headers_missing": ["HSTS", "CSP"],
                    }
                }
            }
        },
    )
    types = {
        edge_type
        for edge in result.edges
        for edge_type in edge.edge_types
    }
    assert {"shared_ip", "shared_asn", "san_cert_link", "saas_dependency"} <= types
    assert any(node.id == "saas:cloudflare" for node in result.nodes)
    assert any(node.id == "saas:google_workspace" for node in result.nodes)
    assert result.choke_points
    assert result.choke_points[0].cascade_score >= result.choke_points[0].risk_score
    assert result.summary["correlated_edges"] >= 4


def test_apply_forecast_paths_marks_cytoscape_edges():
    graph = build_asset_graph(
        "example.com",
        [
            {
                "name": "www.example.com",
                "dns": {"A": ["203.0.113.10"]},
                "services": [],
            }
        ],
        [
            {
                "cve_id": "CVE-2024-0001",
                "cvss_score": 9.8,
                "tri": 9.8,
                "affected": [{"technology_id": 0}],
            }
        ],
    )
    apply_forecast_paths(
        graph,
        {
            "id": 7,
            "status": "completed",
            "overall_forecast": {"threat_level": "high_rising"},
            "attack_paths": [
                {
                    "id": "path-1",
                    "title": "Test path",
                    "probability": 80,
                    "node_ids": [
                        "domain:example.com",
                        "subdomain:www.example.com",
                        "cve:CVE-2024-0001",
                    ],
                }
            ],
        },
    )
    payload = to_cytoscape(graph)
    assert payload["forecast"]["id"] == 7
    forecast_edges = [
        edge["data"]
        for edge in payload["elements"]["edges"]
        if edge["data"].get("ai_forecast_path")
    ]
    assert forecast_edges
    assert any(
        edge.get("edge_type") == "ai_forecast_path"
        or "ai_forecast_path" in str(edge.get("edge_types"))
        for edge in forecast_edges
    )


@pytest.mark.asyncio
async def test_llm_json_retries_empty_response_and_ignores_reasoning(
    settings: Settings,
):
    completions = FakeCompletions(
        [
            {
                "content": "",
                "reasoning_content": '{"should": "be ignored"}',
            },
            {
                "content": '```json\n{"ok": true}\n```',
            },
        ]
    )
    client = LLMClient(settings, client=FakeOpenAI(completions))  # type: ignore[arg-type]
    try:
        result = await client.chat_json(
            [{"role": "user", "content": "Return json for the schema."}],
            schema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
        )
    finally:
        await client.close()
    assert result == {"ok": True}
    assert len(completions.calls) == 2
    assert completions.calls[0]["response_format"] == {"type": "json_object"}
    assert completions.calls[0]["max_tokens"] >= 4096
    prompt = "\n".join(
        str(message.get("content") or "")
        for message in completions.calls[0]["messages"]
    )
    assert "json" in prompt.lower()
    assert "Reference JSON schema" in prompt


@pytest.mark.asyncio
async def test_llm_json_retries_pydantic_validation(settings: Settings):
    class Payload(BaseModel):
        count: int = Field(ge=1)

    completions = FakeCompletions(
        [
            {"content": '{"count": 0}'},
            {"content": '{"count": 2}'},
        ]
    )
    client = LLMClient(settings, client=FakeOpenAI(completions))  # type: ignore[arg-type]
    try:
        result = await client.chat_json(
            [{"role": "user", "content": "Return json."}],
            schema=Payload.model_json_schema(),
            validator=Payload.model_validate,
            max_retries=1,
        )
    finally:
        await client.close()
    assert result.count == 2
    assert len(completions.calls) == 2


@pytest.mark.asyncio
async def test_llm_json_fails_after_retry_budget(settings: Settings):
    completions = FakeCompletions([{"content": ""}, {"content": ""}])
    client = LLMClient(settings, client=FakeOpenAI(completions))  # type: ignore[arg-type]
    try:
        with pytest.raises(LLMError):
            await client.chat_json(
                [{"role": "user", "content": "Return json."}],
                max_retries=1,
            )
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_forecaster_persists_ai_paths(
    settings: Settings, repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    llm = FakeLLM()
    forecaster = RiskForecaster(settings, repository=repository, llm=llm)
    try:
        result = await forecaster.run(scan_id)
    finally:
        await forecaster.close()
    assert result["status"] == "completed"
    assert result["fallback"] is False
    assert result["overall_forecast"]["threat_level"] == "high_rising"
    assert len(result["attack_paths"]) == 3
    assert result["dependencies"]["summary"]["target"] == "example.com"
    stored = await repository.get_latest_risk_forecast(scan_id)
    assert stored is not None
    assert stored["attack_paths"][0]["id"] == "path-1"
    assert llm.calls


@pytest.mark.asyncio
async def test_forecaster_falls_back_when_llm_is_empty(
    settings: Settings, repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    forecaster = RiskForecaster(settings, repository=repository, llm=FailingLLM())
    try:
        result = await forecaster.run(scan_id)
    finally:
        await forecaster.close()
    assert result["status"] == "completed"
    assert result["fallback"] is True
    assert result["model"] == "deterministic-fallback"
    assert len(result["attack_paths"]) >= 3
    assert result["choke_points_analysis"]


@pytest.mark.asyncio
async def test_forecast_api_and_graph_overlay(
    settings: Settings,
    database: Database,
    repository: Repository,
    populated_scan,
    monkeypatch: pytest.MonkeyPatch,
):
    scan_id = str(populated_scan["scan_id"])
    payload = _forecast_payload()

    async def fake_chat_json(self, messages, **kwargs):
        return payload

    monkeypatch.setattr(LLMClient, "chat_json", fake_chat_json)
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            created = await client.post(f"/api/scans/{scan_id}/forecast")
            assert created.status_code == 200, created.text
            forecast = created.json()
            assert forecast["status"] == "completed"
            assert len(forecast["attack_paths"]) == 3

            fetched = await client.get(f"/api/scans/{scan_id}/forecast")
            assert fetched.status_code == 200
            assert fetched.json()["forecast"]["id"] == forecast["id"]

            graph = await client.get(
                f"/api/scans/{scan_id}/graph?include_forecast=true"
            )
            assert graph.status_code == 200
            data = graph.json()
            assert data["forecast"]["id"] == forecast["id"]
            assert any(
                edge["data"].get("ai_forecast_path")
                for edge in data["elements"]["edges"]
            )

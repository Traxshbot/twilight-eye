from __future__ import annotations

from typing import Any

import httpx
import pytest

from twilight.ai.chat import ChatService
from twilight.ai.llm import LLMClient, LLMError
from twilight.api.app import create_app
from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.core.repository import Repository


class FakeChatLLM:
    def __init__(self, plans: list[dict[str, Any]]) -> None:
        self.plans = plans
        self.calls: list[list[dict[str, str]]] = []

    async def chat_json(
        self,
        messages: list[dict[str, str]],
        *,
        validator: Any = None,
        **kwargs: Any,
    ) -> Any:
        self.calls.append(messages)
        plan = self.plans.pop(0)
        return validator(plan) if validator is not None else plan

    async def close(self) -> None:
        return None


class FailingChatLLM:
    async def chat_json(self, *args: Any, **kwargs: Any) -> Any:
        raise LLMError("empty response")

    async def close(self) -> None:
        return None


async def _add_second_asset(repository: Repository, scan_id: str) -> dict[str, int]:
    subdomain_id = await repository.add_subdomain(
        scan_id, "api.example.com", "test", resolved=True
    )
    await repository.add_dns_record(scan_id, subdomain_id, "A", "203.0.113.11")
    ip_id = await repository.add_ip(scan_id, "203.0.113.11")
    service_id = await repository.add_service(
        scan_id,
        subdomain_id,
        port=8080,
        scheme="http",
        url="http://api.example.com:8080/",
        open=True,
        status_code=200,
        ip_id=ip_id,
    )
    tech_id = await repository.add_technology(
        scan_id,
        service_id,
        name="nginx",
        vendor="nginx",
        product="nginx",
        version="1.18.0",
        cpe="cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
        confidence=0.9,
        evidence=["header:server=nginx/1.18.0"],
    )
    await repository.add_vulnerabilities(
        scan_id,
        [
            {
                "cve_id": "CVE-2023-0002",
                "technology_id": tech_id,
                "description": "Old nginx vulnerability",
                "cvss_score": 7.5,
                "cvss_severity": "high",
                "epss": 0.2,
                "tri": 7.2,
                "tri_severity": "high",
                "match_confidence": "unversioned",
                "published": "2023-01-01T00:00:00",
            }
        ],
    )
    return {
        "subdomain_id": subdomain_id,
        "ip_id": ip_id,
        "service_id": service_id,
        "tech_id": tech_id,
    }


@pytest.mark.asyncio
async def test_compact_summary_and_filter_are_bounded(
    repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    extra = await _add_second_asset(repository, scan_id)
    for index in range(14):
        await repository.add_vulnerabilities(
            scan_id,
            [
                {
                    "cve_id": f"CVE-2024-{2000 + index}",
                    "technology_id": extra["tech_id"],
                    "description": "bulk test CVE",
                    "cvss_score": 5.0,
                    "cvss_severity": "medium",
                    "epss": 0.01,
                    "tri": 4.0 + index / 10,
                    "tri_severity": "medium",
                    "published": "2024-01-01T00:00:00",
                }
            ],
        )
    summary = await repository.get_compact_scan_summary(scan_id)
    assert summary is not None
    assert summary["counts"]["subdomains"] == 2
    assert summary["counts"]["cves"] >= 16
    assert len(summary["top_cves"]) == 10
    assert 443 in summary["ports"] and 8080 in summary["ports"]
    assert len(summary["technologies"]) <= 80

    result = await repository.filter_perimeter(scan_id, {"reset_all": True})
    assert result["counts"]["matched_subdomains"] == 2
    assert result["counts"]["matched_cves"] >= 16
    assert len(result["subdomains"]) <= 15
    assert len(result["cves"]) <= 15
    assert "subdomain:www.example.com" in result["matched_node_ids"]
    assert "subdomain:api.example.com" in result["matched_node_ids"]


@pytest.mark.asyncio
async def test_filter_perimeter_ports_kev_and_confirmed(
    repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    await _add_second_asset(repository, scan_id)

    by_port = await repository.filter_perimeter(scan_id, {"ports": [8080]})
    assert by_port["counts"]["matched_subdomains"] == 1
    assert by_port["subdomains"][0]["name"] == "api.example.com"
    assert by_port["subdomains"][0]["ports"] == [8080]
    assert "subdomain:api.example.com" in by_port["matched_node_ids"]
    assert any(node.startswith("cve:CVE-2023-0002") for node in by_port["matched_node_ids"])

    kev = await repository.filter_perimeter(scan_id, {"kev_only": True})
    assert kev["counts"]["matched_cves"] == 1
    assert kev["cves"][0]["cve_id"] == "CVE-2024-0001"

    confirmed = await repository.filter_perimeter(scan_id, {"confirmed_only": True})
    assert all(item["cve_id"] != "CVE-2023-0002" for item in confirmed["cves"])

    tech = await repository.filter_perimeter(scan_id, {"technologies": ["nginx"]})
    assert tech["counts"]["matched_subdomains"] == 2
    assert tech["counts"]["matched_cves"] == 2


@pytest.mark.asyncio
async def test_chat_multistep_refinement_and_history(
    settings: Settings, repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    llm = FakeChatLLM(
        [
            {
                "filter_criteria": {"kev_only": True},
                "target_view": "cve",
            },
            {
                "filter_criteria": {"confirmed_only": True, "technologies": ["nginx"]},
                "target_view": "graph",
            },
        ]
    )
    service = ChatService(settings, repository=repository, llm=llm)
    try:
        first = await service.respond(scan_id, "Покажи только KEV", auto_filter=True)
        second = await service.respond(
            scan_id,
            "Теперь оставь только подтверждённые nginx",
            auto_filter=True,
            current_filters=first["ui_action"]["filter_criteria"],
        )
        history = await service.history(scan_id)
    finally:
        await service.close()

    assert first["ui_action"]["matched_counts"]["matched_cves"] == 1
    assert first["ui_action"]["target_view"] == "cve"
    assert second["ui_action"]["filter_criteria"]["confirmed_only"] is True
    assert second["ui_action"]["filter_criteria"]["technologies"] == ["nginx"]
    assert second["ui_action"]["target_view"] == "graph"
    assert len(history) == 4
    assert [item["role"] for item in history] == [
        "user",
        "assistant",
        "user",
        "assistant",
    ]
    assert any(message["role"] == "assistant" for message in llm.calls[1])
    assert "COMPACT_PERIMETER_SUMMARY_JSON" in llm.calls[0][-1]["content"]


@pytest.mark.asyncio
async def test_chat_rule_fallback_reset_and_large_prompt_bound(
    settings: Settings, repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    service = ChatService(settings, repository=repository, llm=FailingChatLLM())
    try:
        result = await service.respond(scan_id, "покажи KEV nginx", auto_filter=True)
        reset = await service.respond(scan_id, "сбрось фильтры", auto_filter=True)
    finally:
        await service.close()
    assert result["source"] == "rules"
    assert result["ui_action"]["filter_criteria"]["kev_only"] is True
    assert "nginx" in result["ui_action"]["filter_criteria"]["technologies"]
    assert reset["ui_action"]["reset"] is True
    assert reset["ui_action"]["matched_counts"]["matched_cves"] >= 1


@pytest.mark.asyncio
async def test_chat_api_history_and_delete(
    settings: Settings,
    database: Database,
    repository: Repository,
    populated_scan,
    monkeypatch: pytest.MonkeyPatch,
):
    scan_id = str(populated_scan["scan_id"])
    plan = {"filter_criteria": {"kev_only": True}, "target_view": "cve"}

    async def fake_chat_json(self, messages, **kwargs):
        return plan

    monkeypatch.setattr(LLMClient, "chat_json", fake_chat_json)
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            sent = await client.post(
                f"/api/scans/{scan_id}/chat",
                json={"message": "Покажи KEV", "auto_filter": True},
            )
            assert sent.status_code == 200, sent.text
            payload = sent.json()
            assert payload["matched_counts"]["matched_cves"] == 1
            assert payload["ui_action"]["target_view"] == "cve"

            history = await client.get(f"/api/scans/{scan_id}/chat")
            assert history.status_code == 200
            assert len(history.json()["messages"]) == 2

            cleared = await client.delete(f"/api/scans/{scan_id}/chat")
            assert cleared.status_code == 200
            assert cleared.json()["deleted"] == 2
            assert (await client.get(f"/api/scans/{scan_id}/chat")).json()["messages"] == []

            global_reply = await client.post(
                "/api/scans/0/chat",
                json={"message": "Топ критических с KEV", "auto_filter": False},
            )
            assert global_reply.status_code == 200
            assert "matched_counts" in global_reply.json()

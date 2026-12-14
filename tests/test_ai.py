from __future__ import annotations

import pytest

from twilight.ai.llm import LLMError, extract_json
from twilight.ai.oracle import AIOracle
from twilight.core.repository import Repository


class FakeLLM:
    def __init__(self, response: dict, *, fail: bool = False) -> None:
        self.response = response
        self.fail = fail
        self.messages = None
        self.closed = False

    async def chat_json(self, messages, **kwargs):
        self.messages = messages
        if self.fail:
            raise LLMError("endpoint down")
        return self.response

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_oracle_triage_grounded_and_hallucination_filtered(
    settings, repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    fake = FakeLLM(
        {
            "executive_summary": "One critical KEV vulnerability requires immediate patching.",
            "triage": [
                {
                    "cve_id": "CVE-2024-0001",
                    "applicable": True,
                    "verdict": "confirmed",
                    "confidence": 0.94,
                    "reasoning": "Observed nginx 1.24.0 falls within the affected range.",
                    "recommendation": "Update nginx to 1.25.0 or later.",
                },
                {
                    "cve_id": "CVE-2099-9999",
                    "applicable": True,
                    "verdict": "confirmed",
                    "confidence": 0.99,
                    "reasoning": "Hallucinated.",
                    "recommendation": "N/A",
                },
            ],
            "remediation_plan": "1. Patch nginx.\n2. Re-scan.",
        }
    )
    oracle = AIOracle(settings, repository=repository, llm=fake)
    report = await oracle.run(scan_id)

    assert report["status"] == "completed"
    assert len(report["triage"]) == 1
    assert report["triage"][0]["cve_id"] == "CVE-2024-0001"
    assert report["executive_summary"].startswith("One critical")
    assert "Patch nginx" in report["remediation_plan"]
    assert fake.messages is not None
    assert "CVE-2024-0001" in fake.messages[1]["content"]
    assert "CVE-2099-9999" not in fake.messages[1]["content"]

    vulns = await repository.get_scan_vulnerabilities(scan_id)
    item = vulns["items"][0]
    assert item["ai_applicable"] is True
    assert item["ai_verdict"] == "confirmed"
    assert item["ai_confidence"] == pytest.approx(0.94)


@pytest.mark.asyncio
async def test_oracle_persists_failure_on_llm_error(
    settings, repository: Repository, populated_scan
):
    scan_id = str(populated_scan["scan_id"])
    oracle = AIOracle(settings, repository=repository, llm=FakeLLM({}, fail=True))
    report = await oracle.run(scan_id)
    assert report["status"] == "failed"
    assert "endpoint down" in (report["error"] or "")


@pytest.mark.asyncio
async def test_oracle_deterministic_empty_report(settings, repository: Repository):
    scan = await repository.create_scan("empty.example.com")
    await repository.finalize_scan(scan["id"])
    fake = FakeLLM({"unexpected": True})
    report = await AIOracle(settings, repository=repository, llm=fake).run(scan["id"])
    assert report["status"] == "completed"
    assert report["triage"] == []
    assert "No confirmed CVEs" in report["executive_summary"]
    assert fake.messages is None


def test_extract_json_tolerates_fences():
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('prefix {"b": 2} suffix') == {"b": 2}
    with pytest.raises(LLMError):
        extract_json("not json")

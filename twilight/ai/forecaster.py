"""Defensive attack-surface risk forecasting with structured LLM output.

The forecaster combines correlated dependency edges, confirmed CVE/TRI facts,
CISA KEV, EPSS velocity and posture findings into a compact snapshot.  The LLM
returns a Pydantic-validated forecast; node IDs are always checked against the
actual graph before persistence.  No exploit generation is performed.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Mapping

import networkx as nx
from pydantic import BaseModel, Field, field_validator

from twilight.ai.llm import LLMClient, LLMError
from twilight.core.config import Settings, get_settings
from twilight.core.correlator import CorrelationResult, correlate_assets
from twilight.core.graph import build_asset_graph, graph_summary
from twilight.core.repository import Repository

logger = logging.getLogger(__name__)

THREAT_LEVELS = {
    "critical_imminent",
    "high_rising",
    "moderate_stable",
    "low",
}
TREND_DIRECTIONS = {"rising", "stable", "declining"}


class ForecastError(RuntimeError):
    """Raised when a forecast cannot be produced or validated."""


class TrendForecast(BaseModel):
    horizon_days: int = Field(ge=30, le=90)
    direction: str = Field(default="stable")
    probability: int = Field(default=50, ge=0, le=100)
    summary: str = Field(default="", max_length=2000)

    @field_validator("direction", mode="before")
    @classmethod
    def _direction(cls, value: Any) -> str:
        normalized = str(value or "stable").strip().lower()
        return normalized if normalized in TREND_DIRECTIONS else "stable"

    @field_validator("probability", mode="before")
    @classmethod
    def _probability(cls, value: Any) -> int:
        return _clamp_int(value, 0, 100, 50)


class AttackPath(BaseModel):
    id: str = Field(min_length=1, max_length=80)
    title: str = Field(min_length=1, max_length=300)
    probability: int = Field(default=50, ge=0, le=100)
    impact_score: float = Field(default=5.0, ge=0.0, le=10.0)
    node_ids: list[str] = Field(default_factory=list)
    dependency_factors: list[str] = Field(default_factory=list)
    mitigation_steps: list[str] = Field(default_factory=list)

    @field_validator("probability", mode="before")
    @classmethod
    def _probability(cls, value: Any) -> int:
        return _clamp_int(value, 0, 100, 50)

    @field_validator("impact_score", mode="before")
    @classmethod
    def _impact(cls, value: Any) -> float:
        return _clamp_float(value, 0.0, 10.0, 5.0)

    @field_validator("node_ids", "dependency_factors", "mitigation_steps", mode="before")
    @classmethod
    def _list_of_strings(cls, value: Any) -> list[str]:
        return [str(item) for item in value or [] if str(item).strip()]


class ChokePointAnalysis(BaseModel):
    node_id: str = Field(min_length=1, max_length=300)
    label: str = Field(default="", max_length=300)
    risk_score: float = Field(default=0.0, ge=0.0, le=10.0)
    cascade_impact: str = Field(default="", max_length=2000)
    priority: int = Field(default=1, ge=1, le=5)
    break_chain_steps: list[str] = Field(default_factory=list)

    @field_validator("risk_score", mode="before")
    @classmethod
    def _risk(cls, value: Any) -> float:
        return _clamp_float(value, 0.0, 10.0, 0.0)

    @field_validator("break_chain_steps", mode="before")
    @classmethod
    def _steps(cls, value: Any) -> list[str]:
        return [str(item) for item in value or [] if str(item).strip()]


class OverallForecast(BaseModel):
    threat_level: str = Field(default="moderate_stable")
    summary: str = Field(default="", max_length=4000)
    trend_30d: TrendForecast = Field(
        default_factory=lambda: TrendForecast(horizon_days=30)
    )
    trend_90d: TrendForecast = Field(
        default_factory=lambda: TrendForecast(horizon_days=90)
    )

    @field_validator("threat_level", mode="before")
    @classmethod
    def _threat_level(cls, value: Any) -> str:
        normalized = str(value or "moderate_stable").strip().lower()
        return normalized if normalized in THREAT_LEVELS else "moderate_stable"


class RiskForecastPayload(BaseModel):
    overall_forecast: OverallForecast
    attack_paths: list[AttackPath] = Field(min_length=3, max_length=6)
    choke_points_analysis: list[ChokePointAnalysis] = Field(default_factory=list)


def _clamp_int(value: Any, low: int, high: int, fallback: int) -> int:
    try:
        return max(low, min(high, int(float(value))))
    except (TypeError, ValueError):
        return fallback


def _clamp_float(value: Any, low: float, high: float, fallback: float) -> float:
    try:
        return round(max(low, min(high, float(value))), 2)
    except (TypeError, ValueError):
        return fallback


class RiskForecaster:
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

    async def run(self, scan_id: str) -> dict[str, Any]:
        assets = await self.repository.get_scan_assets(scan_id)
        vulnerabilities = await self.repository.get_scan_vulnerabilities(scan_id)
        if assets is None or vulnerabilities is None:
            raise ForecastError(f"scan not found: {scan_id}")
        scan = assets.get("scan") or {}
        correlation = correlate_assets(
            str(scan.get("target") or ""),
            assets.get("subdomains") or [],
            vulnerabilities.get("items") or [],
            ips=assets.get("ips") or [],
            scan_osint=assets.get("osint") or {},
        )
        graph = build_asset_graph(
            str(scan.get("target") or ""),
            assets.get("subdomains") or [],
            vulnerabilities.get("items") or [],
            ips=assets.get("ips") or [],
            correlations=correlation.as_dict(),
        )
        snapshot = self._snapshot(scan_id, scan, assets, vulnerabilities, graph, correlation)
        forecast_id = await self.repository.create_risk_forecast(
            scan_id,
            model=self.settings.llm_model,
            language=self.settings.llm_report_language,
            dependencies=correlation.as_dict(),
            snapshot=snapshot,
        )
        fallback = False
        try:
            payload, raw_response, model = await self._ask_llm(snapshot, graph)
        except (LLMError, ForecastError, ValueError, TypeError) as exc:
            logger.warning("forecast LLM failed for %s: %s", scan_id, exc)
            payload = self._fallback_forecast(snapshot, graph, correlation)
            raw_response = json.dumps(
                {
                    "mode": "deterministic_fallback",
                    "reason": f"{type(exc).__name__}: {exc}",
                },
                ensure_ascii=False,
            )
            model = "deterministic-fallback"
            fallback = True
        payload = self._sanitize_payload(payload, graph, correlation)
        await self.repository.complete_risk_forecast(
            forecast_id,
            overall_forecast=payload["overall_forecast"],
            attack_paths=payload["attack_paths"],
            choke_points_analysis=payload["choke_points_analysis"],
            raw_response=raw_response,
            model=model,
        )
        result = await self.repository.get_latest_risk_forecast(scan_id)
        if result is None:
            raise ForecastError("forecast was not persisted")
        result["fallback"] = fallback
        return result

    def _snapshot(
        self,
        scan_id: str,
        scan: Mapping[str, Any],
        assets: Mapping[str, Any],
        vulnerabilities: Mapping[str, Any],
        graph: nx.DiGraph,
        correlation: CorrelationResult,
    ) -> dict[str, Any]:
        items = list(vulnerabilities.get("items") or [])
        items.sort(
            key=lambda item: (
                bool(item.get("kev")),
                float(item.get("tri") or 0),
                float(item.get("epss") or 0),
            ),
            reverse=True,
        )
        scored_cves = []
        for item in items[:80]:
            scored_cves.append(
                {
                    "cve_id": item.get("cve_id"),
                    "description": str(item.get("description") or "")[:700],
                    "cvss": item.get("cvss_score"),
                    "tri": item.get("tri"),
                    "severity": item.get("severity"),
                    "kev": bool(item.get("kev")),
                    "epss": item.get("epss"),
                    "epss_delta": item.get("epss_delta"),
                    "epss_spike": bool(item.get("epss_spike")),
                    "cwe": item.get("cwe") or [],
                    "affected": [
                        {
                            "subdomain": affected.get("subdomain"),
                            "product": affected.get("product"),
                            "version": affected.get("version"),
                            "cpe": affected.get("cpe"),
                        }
                        for affected in (item.get("affected") or [])[:8]
                        if isinstance(affected, Mapping)
                    ],
                }
            )
        posture = (assets.get("osint") or {}).get("posture") or {}
        posture_findings = [
            {
                "id": finding.get("id"),
                "category": finding.get("category"),
                "severity": finding.get("severity"),
                "title": finding.get("title"),
                "detail": str(finding.get("detail") or "")[:400],
                "evidence": (finding.get("evidence") or [])[:4],
            }
            for finding in (posture.get("findings") or [])[:30]
            if isinstance(finding, Mapping)
        ]
        node_index = [
            {
                "id": node_id,
                "kind": attrs.get("kind"),
                "label": attrs.get("label"),
                "tri": attrs.get("tri"),
                "severity": attrs.get("severity"),
            }
            for node_id, attrs in graph.nodes(data=True)
        ]
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scan_id": scan_id,
            "target": scan.get("target"),
            "exposure": scan.get("exposure"),
            "counts": assets.get("counts") or {},
            "graph_summary": graph_summary(graph),
            "node_index": node_index[:800],
            "dependencies": {
                "summary": correlation.summary,
                "edges": [edge.as_dict() for edge in correlation.edges[:160]],
                "saas_nodes": [node.as_dict() for node in correlation.nodes[:80]],
            },
            "choke_points": [point.as_dict() for point in correlation.choke_points],
            "vulnerabilities": scored_cves,
            "posture": {
                "score": posture.get("score"),
                "stats": posture.get("stats") or {},
                "findings": posture_findings,
            },
            "methodology": {
                "scope": "defensive external attack surface and dependency forecast only",
                "risk_formula": "TRI + posture cascade + correlation degree",
                "forbidden": "no exploit or PoC generation",
            },
        }

    def _system_prompt(self, language: str) -> str:
        if language == "ru":
            return (
                "Ты — старший инженер по защите поверхности атаки в Twilight Eye. "
                "Работай только в defensive-режиме: прогнозируй каскадный риск, "
                "приоритизируй защиту, не создавай эксплойты, PoC или инструкции "
                "по атаке. Верни строго один JSON-объект по схеме из системного "
                "сообщения; слово json и эталонная схема обязательны. "
                "Используй только node_id из BEGIN_FORECAST_JSON; не выдумывай ID. "
                "Сформируй 3–6 сценариев, каждый с точным списком node_ids, "
                "dependency_factors и mitigation_steps. Верни overall_forecast "
                "с threat_level, trend_30d, trend_90d и choke_points_analysis."
            )
        return (
            "You are a senior attack-surface defense engineer for Twilight Eye. "
            "Work strictly defensively: forecast cascade risk and prioritize "
            "protection. Never generate exploits, PoCs or attack instructions. "
            "Return ONLY one JSON object matching the reference schema; the word "
            "json and the schema are mandatory. Use only node IDs present in "
            "BEGIN_FORECAST_JSON. Produce 3–6 scenarios with exact node_ids, "
            "dependency_factors and mitigation_steps. Include overall_forecast "
            "with threat_level, trend_30d, trend_90d and choke_points_analysis."
        )

    def _user_prompt(self, snapshot: Mapping[str, Any], language: str) -> str:
        instruction = (
            "Проанализируй коррелированный граф, choke points, подтверждённые CVE "
            "с TRI/KEV/EPSS velocity и posture-аудит. Спрогнозируй 3–6 наиболее "
            "вероятных каскадных сценариев и приоритетный план разрыва цепочек."
            if language == "ru"
            else "Analyze the correlated graph, choke points, confirmed CVEs with "
            "TRI/KEV/EPSS velocity and posture findings. Forecast 3–6 likely "
            "cascade scenarios and a prioritized chain-break plan."
        )
        return (
            f"{instruction}\n\nBEGIN_FORECAST_JSON\n"
            + json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
            + "\nEND_FORECAST_JSON"
        )

    async def _ask_llm(
        self, snapshot: Mapping[str, Any], graph: nx.DiGraph
    ) -> tuple[dict[str, Any], str, str]:
        schema = RiskForecastPayload.model_json_schema()
        messages = [
            {"role": "system", "content": self._system_prompt(self.settings.llm_report_language)},
            {"role": "user", "content": self._user_prompt(snapshot, self.settings.llm_report_language)},
        ]
        try:
            result = await self.llm.chat_json(
                messages,
                schema=schema,
                validator=RiskForecastPayload.model_validate,
                temperature=min(self.settings.llm_temperature, 0.2),
                max_tokens=max(4096, self.settings.llm_max_tokens),
                max_retries=2,
            )
        except (LLMError, ValueError) as exc:
            raise ForecastError(str(exc)) from exc
        if isinstance(result, RiskForecastPayload):
            payload = result.model_dump()
        elif isinstance(result, Mapping):
            payload = RiskForecastPayload.model_validate(result).model_dump()
        else:
            raise ForecastError("LLM returned an unsupported forecast object")
        return payload, json.dumps(payload, ensure_ascii=False), self.settings.llm_model

    def _sanitize_payload(
        self,
        payload: Mapping[str, Any],
        graph: nx.DiGraph,
        correlation: CorrelationResult,
    ) -> dict[str, Any]:
        try:
            model = RiskForecastPayload.model_validate(payload)
        except Exception as exc:  # noqa: BLE001 - fallback is mandatory
            logger.warning("forecast payload failed validation: %s", exc)
            return self._fallback_forecast({}, graph, correlation)
        graph_nodes = set(graph.nodes)
        paths: list[dict[str, Any]] = []
        for path in model.attack_paths:
            node_ids = [node for node in path.node_ids if node in graph_nodes]
            if len(node_ids) < 2:
                continue
            data = path.model_dump()
            data["node_ids"] = node_ids
            paths.append(data)
        if len(paths) < 3:
            fallback = self._fallback_forecast({}, graph, correlation)
            paths.extend(fallback["attack_paths"])
        unique: dict[tuple[str, ...], dict[str, Any]] = {}
        for path in paths:
            key = tuple(path.get("node_ids") or [])
            if len(key) < 2:
                continue
            unique.setdefault(key, path)
        paths = list(unique.values())[:6]
        while len(paths) < 3:
            paths.append(
                {
                    "id": f"fallback-{len(paths) + 1}",
                    "title": "Недостаточно связанных узлов для отдельного сценария",
                    "probability": 10,
                    "impact_score": 1.0,
                    "node_ids": [f"domain:{graph.graph.get('target', '')}"],
                    "dependency_factors": [],
                    "mitigation_steps": ["Продолжать мониторинг и повторный скан."],
                }
            )
        choke_points = []
        for analysis in model.choke_points_analysis:
            if analysis.node_id in graph_nodes:
                choke_points.append(analysis.model_dump())
        for point in correlation.choke_points:
            if not any(item["node_id"] == point.node_id for item in choke_points):
                choke_points.append(
                    {
                        "node_id": point.node_id,
                        "label": point.label,
                        "risk_score": point.risk_score,
                        "cascade_impact": (
                            f"Связность {point.degree}, TRI {point.tri:.1f}, "
                            f"posture penalty {point.posture_penalty:.1f}."
                        ),
                        "priority": min(5, len(choke_points) + 1),
                        "break_chain_steps": [
                            "Снизить зависимость от узла и сегментировать доступ.",
                            "Устранить posture-проблемы и подтвердить владельца зависимости.",
                        ],
                    }
                )
        overall = model.overall_forecast.model_dump()
        overall["trend_30d"]["horizon_days"] = 30
        overall["trend_90d"]["horizon_days"] = 90
        return {
            "overall_forecast": overall,
            "attack_paths": paths,
            "choke_points_analysis": choke_points[:5],
        }

    def _fallback_forecast(
        self,
        snapshot: Mapping[str, Any],
        graph: nx.DiGraph,
        correlation: CorrelationResult,
    ) -> dict[str, Any]:
        target = str(graph.graph.get("target") or snapshot.get("target") or "")
        domain_id = f"domain:{target}"
        vulnerabilities = list(snapshot.get("vulnerabilities") or [])
        paths: list[dict[str, Any]] = []
        for item in vulnerabilities:
            cve_id = str(item.get("cve_id") or "")
            cve_node = f"cve:{cve_id}"
            if cve_node not in graph or domain_id not in graph:
                continue
            try:
                node_ids = nx.shortest_path(graph, domain_id, cve_node)
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                node_ids = [domain_id, cve_node]
            tri = float(item.get("tri") or 0)
            paths.append(
                {
                    "id": f"cve-{cve_id.lower()}",
                    "title": f"{cve_id} → подтверждённый риск на периметре",
                    "probability": min(97, max(15, int(tri * 9 + (10 if item.get("kev") else 0)))),
                    "impact_score": min(10.0, max(tri, float(item.get("cvss") or 0))),
                    "node_ids": node_ids,
                    "dependency_factors": [
                        value
                        for edge in correlation.edges
                        if edge.source in node_ids and edge.target in node_ids
                        for value in [edge.dependency_reason]
                        if value
                    ][:5]
                    or ["подтверждённая CVE-связь через CPE"],
                    "mitigation_steps": [
                        "Обновить затронутый компонент до исправленной версии.",
                        "Проверить доступность сервиса из интернета и ограничить лишние порты.",
                        "Повторно проверить CVE после патча.",
                    ],
                }
            )
            if len(paths) >= 6:
                break
        for point in correlation.choke_points:
            if len(paths) >= 6:
                break
            if point.node_id not in graph:
                continue
            try:
                node_ids = nx.shortest_path(graph, domain_id, point.node_id)
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                node_ids = [domain_id, point.node_id]
            if any(path["node_ids"] == node_ids for path in paths):
                continue
            paths.append(
                {
                    "id": f"dependency-{point.kind}-{len(paths) + 1}",
                    "title": f"Концентрация зависимости: {point.label}",
                    "probability": min(95, max(12, int(point.cascade_score * 10))),
                    "impact_score": round(point.risk_score, 2),
                    "node_ids": node_ids,
                    "dependency_factors": point.dependency_reasons
                    or [f"degree={point.degree}"],
                    "mitigation_steps": [
                        "Разорвать общую зависимость или сегментировать доступ.",
                        "Устранить posture-проблемы и подтвердить владельца SaaS/ASN.",
                    ],
                }
            )
        if not paths:
            paths.append(
                {
                    "id": "baseline-1",
                    "title": "Базовый сценарий: связанных компонентов не найдено",
                    "probability": 5,
                    "impact_score": 1.0,
                    "node_ids": [domain_id],
                    "dependency_factors": [],
                    "mitigation_steps": ["Продолжать мониторинг поверхности атаки."],
                }
            )
        while len(paths) < 3:
            base = paths[0]
            clone = dict(base)
            clone["id"] = f"{base['id']}-{len(paths) + 1}"
            clone["title"] = f"{base['title']} (вариант {len(paths) + 1})"
            paths.append(clone)
        max_tri = max(
            (float(item.get("tri") or 0) for item in vulnerabilities), default=0.0
        )
        kev_count = sum(1 for item in vulnerabilities if item.get("kev"))
        if kev_count and max_tri >= 9:
            level = "critical_imminent"
        elif max_tri >= 7:
            level = "high_rising"
        elif max_tri >= 4:
            level = "moderate_stable"
        else:
            level = "low"
        language = self.settings.llm_report_language
        if language == "ru":
            summary = (
                f"Поверхность {target}: {len(vulnerabilities)} подтверждённых CVE, "
                f"{kev_count} KEV, максимальный TRI {max_tri:.1f}. "
                f"Коррелятор выделил {len(correlation.edges)} зависимостей и "
                f"{len(correlation.choke_points)} точек концентрации."
            )
            trend30 = (
                f"На 30 дней ожидается {'рост' if level in {'critical_imminent', 'high_rising'} else 'стабилизация'} "
                "риска при сохранении текущих зависимостей."
            )
            trend90 = "На 90 дней приоритет — разрыв общих SaaS/ASN и устранение KEV-цепочек."
        else:
            summary = (
                f"Surface {target}: {len(vulnerabilities)} confirmed CVEs, "
                f"{kev_count} KEV, max TRI {max_tri:.1f}. Correlator found "
                f"{len(correlation.edges)} dependencies and "
                f"{len(correlation.choke_points)} choke points."
            )
            trend30 = "Risk is expected to rise while shared dependencies remain unchanged."
            trend90 = "The 90-day priority is breaking shared SaaS/ASN paths and KEV chains."
        trend_dir = (
            "rising" if level in {"critical_imminent", "high_rising"} else "stable"
        )
        choke_analysis = []
        for index, point in enumerate(correlation.choke_points[:5], start=1):
            choke_analysis.append(
                {
                    "node_id": point.node_id,
                    "label": point.label,
                    "risk_score": point.risk_score,
                    "cascade_impact": (
                        f"degree={point.degree}, TRI={point.tri:.1f}, "
                        f"posture={point.posture_penalty:.1f}, cascade={point.cascade_score:.1f}"
                    ),
                    "priority": index,
                    "break_chain_steps": [
                        "Ограничить общий доступ и сегментировать зависимость.",
                        "Устранить posture-риски и подтвердить владельца.",
                    ],
                }
            )
        return {
            "overall_forecast": {
                "threat_level": level,
                "summary": summary,
                "trend_30d": {
                    "horizon_days": 30,
                    "direction": trend_dir,
                    "probability": min(95, max(20, int(max_tri * 9))),
                    "summary": trend30,
                },
                "trend_90d": {
                    "horizon_days": 90,
                    "direction": trend_dir,
                    "probability": min(95, max(20, int(max_tri * 8))),
                    "summary": trend90,
                },
            },
            "attack_paths": paths[:6],
            "choke_points_analysis": choke_analysis,
        }


async def generate_forecast(
    scan_id: str,
    settings: Settings | None = None,
    repository: Repository | None = None,
    *,
    llm: LLMClient | None = None,
) -> dict[str, Any]:
    if repository is None:
        raise ValueError("repository is required")
    forecaster = RiskForecaster(settings, repository=repository, llm=llm)
    try:
        return await forecaster.run(scan_id)
    finally:
        await forecaster.close()


__all__ = [
    "AttackPath",
    "ChokePointAnalysis",
    "ForecastError",
    "OverallForecast",
    "RiskForecastPayload",
    "RiskForecaster",
    "TrendForecast",
    "generate_forecast",
]

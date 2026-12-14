"""Application configuration.

All settings are environment-driven and validated by pydantic-settings.  The
module deliberately exposes a cached :func:`get_settings` factory so that CLI,
API and tests can share one immutable configuration instance.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = Path("data/twilight.db")


class Settings(BaseSettings):
    """Runtime configuration for Twilight Eye.

    ``TWILIGHT_*`` variables map to fields automatically thanks to the env
    prefix.  Third-party variables required by the README (``NVD_API_KEY``,
    ``LLM_*``) are supported through explicit aliases.
    """

    model_config = SettingsConfigDict(
        env_file=(".env", str(PROJECT_ROOT / ".env")),
        env_file_encoding="utf-8",
        env_prefix="TWILIGHT_",
        case_sensitive=False,
        extra="ignore",
        populate_by_name=True,
    )

    # ── Application ──────────────────────────────────────────────────────────
    app_name: str = "Twilight Eye"
    environment: str = "production"
    log_level: str = "INFO"

    # ── Storage ──────────────────────────────────────────────────────────────
    db_path: Path = DEFAULT_DB_PATH

    # ── HTTP probing / politeness ────────────────────────────────────────────
    probe_rate: float = Field(default=10.0, gt=0)
    probe_ports: Annotated[list[int], NoDecode] = [80, 443, 8080, 8443]
    deep_ports: Annotated[list[int], NoDecode] = [
        80,
        443,
        8080,
        8443,
        8000,
        8888,
        3000,
        5000,
        9000,
    ]
    probe_timeout: float = Field(default=12.0, gt=0)
    probe_concurrency: int = Field(default=20, ge=1, le=64)
    concurrency: int = Field(default=20, ge=1, le=64)
    scan_timeout: float = Field(default=180.0, gt=0)
    probe_max_body: int = Field(default=262_144, ge=1024, le=4_194_304)
    user_agent: str = (
        "TwilightEye/1.0 (defensive EASM; +https://github.com/twilight-eye/twilight-eye)"
    )

    # ── DNS ──────────────────────────────────────────────────────────────────
    dns_timeout: float = Field(default=5.0, gt=0)
    dns_lifetime: float = Field(default=8.0, gt=0)
    dns_concurrency: int = Field(default=40, ge=1, le=200)
    dns_resolvers: Annotated[list[str], NoDecode] = []
    dns_wildcard_checks: int = Field(default=2, ge=1, le=10)
    max_subdomains: int = Field(default=120, ge=1, le=10_000)
    # Safety: external EASM must never be tricked into probing RFC1918,
    # loopback, link-local or cloud metadata addresses via hostile DNS.
    allow_private_targets: bool = False

    # ── Certificate Transparency / passive OSINT ─────────────────────────────
    crtsh_url: str = "https://crt.sh/"
    crtsh_timeout: float = Field(default=30.0, gt=0)
    certspotter_enabled: bool = True
    certspotter_url: str = "https://api.certspotter.com/v1/issuances"
    passive_osint_enabled: bool = True
    passive_osint_timeout: float = Field(default=12.0, gt=0)
    passive_osint_concurrency: int = Field(default=4, ge=1, le=20)
    wayback_cdx_url: str = "https://web.archive.org/cdx/search/cdx"

    # ── Posture audit ────────────────────────────────────────────────────────
    posture_enabled: bool = True
    posture_timeout: float = Field(default=10.0, gt=0)
    posture_max_dns_checks: int = Field(default=50, ge=1, le=500)
    posture_max_body: int = Field(default=131_072, ge=1024, le=2_000_000)

    # ── SBOM / lockfile intelligence ─────────────────────────────────────────
    sbom_max_bytes: int = Field(default=8 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    sbom_max_packages: int = Field(default=1_000, ge=1, le=20_000)
    sbom_concurrency: int = Field(default=4, ge=1, le=20)

    # ── OSINT enrichment ─────────────────────────────────────────────────────
    enrichment_enabled: bool = True
    osint_timeout: float = Field(default=12.0, gt=0)
    osint_concurrency: int = Field(default=6, ge=1, le=30)
    osint_max_ips: int = Field(default=30, ge=1, le=500)
    osint_cache_ttl: int = Field(default=86_400, ge=0)
    rdap_url: str = "https://rdap.org/domain/"
    ripeatlas_network_url: str = (
        "https://stat.ripe.net/data/network-info/data.json"
    )
    ripeatlas_as_url: str = "https://stat.ripe.net/data/as-overview/data.json"
    internetdb_url: str = "https://internetdb.shodan.io/"
    shodan_api_base: str = "https://api.shodan.io"
    shodan_api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("SHODAN_API_KEY", "TWILIGHT_SHODAN_API_KEY"),
    )

    # ── NVD ──────────────────────────────────────────────────────────────────
    nvd_api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("NVD_API_KEY", "TWILIGHT_NVD_API_KEY"),
    )
    nvd_api_base: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_cache_ttl: int = Field(default=86_400, ge=0)
    nvd_results_per_page: int = Field(default=200, ge=1, le=2000)
    nvd_max_pages: int = Field(default=3, ge=1, le=20)
    intel_max_cves_per_tech: int = Field(default=100, ge=1, le=1000)
    unversioned_nvd_limit: int = Field(default=25, ge=1, le=500)
    unversioned_risk_multiplier: float = Field(default=0.4, gt=0, le=1)

    # ── OSV.dev / GitHub Advisory ────────────────────────────────────────────
    osv_api_base: str = "https://api.osv.dev/v1"
    osv_cache_ttl: int = Field(default=3_600, ge=0)
    ghsa_api_base: str = "https://api.github.com"
    ghsa_cache_ttl: int = Field(default=3_600, ge=0)
    github_token: str | None = Field(
        default=None,
        validation_alias=AliasChoices("GITHUB_TOKEN", "TWILIGHT_GITHUB_TOKEN"),
    )
    live_search_timeout: float = Field(default=18.0, gt=0)
    live_search_cache_ttl: int = Field(default=1_800, ge=0)

    # ── CVE Services (CVE JSON 5.0) ─────────────────────────────────────────
    cve_services_enabled: bool = True
    cve_services_base: str = "https://cveawg.mitre.org/api/cve"
    cve_services_timeout: float = Field(default=12.0, gt=0)
    cve_services_cache_ttl: int = Field(default=3_600, ge=0)

    # ── CIRCL Vulnerability-Lookup (GCVE / EUVD) ────────────────────────────
    circl_vulnerability_enabled: bool = True
    circl_vulnerability_base: str = "https://vulnerability.circl.lu/api"
    circl_vulnerability_timeout: float = Field(default=12.0, gt=0)
    circl_vulnerability_cache_ttl: int = Field(default=1_800, ge=0)
    circl_vulnerability_last_ttl: int = Field(default=300, ge=0)

    # ── Regional advisories (JVN iPedia / CERT-FR) ───────────────────────────
    regional_feeds_enabled: bool = True
    regional_timeout: float = Field(default=10.0, gt=0)
    regional_cache_ttl: int = Field(default=86_400, ge=0)
    jvn_api_url: str = "https://jvndb.jvn.jp/myjvn"
    certfr_avis_feed_url: str = "https://www.cert.ssi.gouv.fr/avis/feed/"
    certfr_alerte_feed_url: str = "https://www.cert.ssi.gouv.fr/alerte/feed/"
    circl_cve_api_base: str = "https://cve.circl.lu/api/cve/"
    circl_last_url: str = "https://cve.circl.lu/api/last"

    # ── CISA KEV / EPSS ──────────────────────────────────────────────────────
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )
    kev_cache_ttl: int = Field(default=86_400, ge=0)
    epss_api_base: str = "https://api.first.org/data/v1/epss"
    epss_catalog_url: str = "https://epss.cyentia.com/epss_scores-current.csv.gz"
    epss_catalog_limit: int = Field(default=20_000, ge=100, le=300_000)
    epss_cache_ttl: int = Field(default=86_400, ge=0)
    exposure: str = "external"

    # ── AI Oracle ────────────────────────────────────────────────────────────
    llm_api_base: str = Field(
        default="http://localhost:11434/v1",
        validation_alias=AliasChoices("LLM_API_BASE", "TWILIGHT_LLM_API_BASE"),
    )
    llm_api_key: str | None = Field(
        default="ollama",
        validation_alias=AliasChoices("LLM_API_KEY", "TWILIGHT_LLM_API_KEY"),
    )
    llm_model: str = Field(
        default="llama3.1:8b",
        validation_alias=AliasChoices("LLM_MODEL", "TWILIGHT_LLM_MODEL"),
    )
    llm_report_language: str = Field(
        default="ru",
        validation_alias=AliasChoices("LLM_REPORT_LANGUAGE", "TWILIGHT_LLM_REPORT_LANGUAGE"),
    )
    llm_temperature: float = Field(
        default=0.1,
        ge=0,
        le=2,
        validation_alias=AliasChoices("LLM_TEMPERATURE", "TWILIGHT_LLM_TEMPERATURE"),
    )
    llm_timeout: float = Field(
        default=180.0,
        gt=0,
        validation_alias=AliasChoices("LLM_TIMEOUT", "TWILIGHT_LLM_TIMEOUT"),
    )
    llm_max_tokens: int = Field(
        default=4096,
        ge=256,
        validation_alias=AliasChoices("LLM_MAX_TOKENS", "TWILIGHT_LLM_MAX_TOKENS"),
    )

    # ── API ──────────────────────────────────────────────────────────────────
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    # Empty by default: the bundled dashboard is same-origin, and a wildcard
    # CORS policy would let hostile websites trigger localhost scans.
    cors_origins: Annotated[list[str], NoDecode] = []

    # ── Validators ───────────────────────────────────────────────────────────
    @field_validator("probe_ports", "deep_ports", mode="before")
    @classmethod
    def _parse_ports(cls, value: Any) -> list[int]:
        raw: list[Any]
        if value is None or value == "":
            return []
        if isinstance(value, str):
            raw = [part.strip() for part in value.split(",") if part.strip()]
        elif isinstance(value, int):
            raw = [value]
        else:
            raw = list(value)
        ports: list[int] = []
        for item in raw:
            try:
                port = int(item)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid port: {item!r}") from exc
            if not 1 <= port <= 65535:
                raise ValueError(f"port out of range: {port}")
            if port not in ports:
                ports.append(port)
        return ports

    @field_validator("dns_resolvers", "cors_origins", mode="before")
    @classmethod
    def _parse_resolvers(cls, value: Any) -> list[str]:
        if value is None or value == "":
            return []
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()]
        return [str(item).strip() for item in value if str(item).strip()]

    @field_validator("exposure")
    @classmethod
    def _parse_exposure(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"external", "internal"}:
            raise ValueError("exposure must be 'external' or 'internal'")
        return normalized

    @field_validator("llm_report_language")
    @classmethod
    def _parse_language(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"ru", "en"}:
            raise ValueError("LLM_REPORT_LANGUAGE must be 'ru' or 'en'")
        return normalized

    # ── Derived values ───────────────────────────────────────────────────────
    @property
    def database_path(self) -> Path:
        path = self.db_path
        if not path.is_absolute():
            # Relative data paths belong to the operator's working directory,
            # never to a possibly read-only site-packages location.
            path = Path.cwd() / path
        return path.resolve()

    @property
    def database_url(self) -> str:
        return f"sqlite+aiosqlite:///{self.database_path.as_posix()}"

    def scan_ports(self, deep: bool = False) -> list[int]:
        ports = self.probe_ports or [80, 443]
        if deep:
            ports = list(dict.fromkeys([*ports, *self.deep_ports]))
        return ports

    def ensure_directories(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance."""

    settings = Settings()
    settings.ensure_directories()
    return settings


def clear_settings_cache() -> None:
    """Testing helper: forget the cached settings instance."""

    get_settings.cache_clear()

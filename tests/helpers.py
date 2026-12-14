"""Shared fakes for DNS tests and the end-to-end pipeline test."""

from __future__ import annotations

from typing import Any

from twilight.scanners.dns_resolver import DnsAnswer, WildcardInfo


class FakeRecord:
    def __init__(self, record_type: str, value: str) -> None:
        self.record_type = record_type
        self._value = value
        if record_type == "MX":
            preference, _, exchange = value.partition(" ")
            self.preference = int(preference)
            self.exchange = exchange
        else:
            self.preference = 0
            self.exchange = ""
        self.flags = 0
        self.tag = ""
        self.value = ""
        if record_type == "CAA":
            parts = value.split(maxsplit=2)
            if len(parts) == 3:
                self.flags = int(parts[0])
                self.tag = parts[1].lower()
                self.value = parts[2].strip().strip('"')

    def to_text(self) -> str:
        return self._value


class FakeRrset:
    def __init__(self, records: list[FakeRecord], ttl: int = 300) -> None:
        self.records = records
        self.ttl = ttl

    def __iter__(self):
        return iter(self.records)


class FakeAnswer:
    def __init__(self, records: list[FakeRecord], ttl: int = 300) -> None:
        self.rrset = FakeRrset(records, ttl) if records else None


class FakeResolver:
    """Drop-in subset of dns.asyncresolver.Resolver used by DnsScanner."""

    def __init__(
        self,
        records: dict[tuple[str, str], list[str]] | None = None,
        *,
        wildcard_ip: str | None = None,
    ) -> None:
        self.records = records or {}
        self.wildcard_ip = wildcard_ip
        self.timeout = 1
        self.lifetime = 2

    async def resolve(
        self,
        name: str,
        record_type: str,
        raise_on_no_answer: bool = False,
    ) -> FakeAnswer:
        values = self.records.get((name, record_type), [])
        if not values and record_type == "A" and self.wildcard_ip:
            return FakeAnswer([FakeRecord("A", self.wildcard_ip)])
        return FakeAnswer([FakeRecord(record_type, value) for value in values])


class FakeDnsScanner:
    """Deterministic scanner used by the pipeline e2e test."""

    def __init__(
        self,
        addresses: dict[str, list[str]] | None = None,
        *,
        wildcard: bool = False,
    ) -> None:
        self.addresses = addresses or {}
        self.wildcard = wildcard

    async def detect_wildcard(self, domain: str, *, checks: int | None = None) -> WildcardInfo:
        return WildcardInfo(
            domain=domain,
            detected=self.wildcard,
            addresses={"203.0.113.250"} if self.wildcard else set(),
            probes=[],
        )

    async def resolve_many(
        self,
        names: list[str],
        *,
        wildcard_addresses: set[str] | None = None,
        dmarc_names: set[str] | None = None,
    ) -> list[DnsAnswer]:
        answers: list[DnsAnswer] = []
        for name in names:
            answers.append(
                DnsAnswer(
                    name=name,
                    a=list(self.addresses.get(name, [])),
                )
            )
        return answers

    def brute_candidates(self, domain: str, words: list[str] | None = None) -> list[str]:
        return []

    def as_dict(self) -> dict[str, Any]:
        return {"addresses": self.addresses, "wildcard": self.wildcard}

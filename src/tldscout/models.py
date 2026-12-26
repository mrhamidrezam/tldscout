"""Core typed data models for tldscout."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class DomainStatus(StrEnum):
    """Normalized availability status for a queried domain."""

    AVAILABLE = "available"
    REGISTERED = "registered"
    RESERVED = "reserved"
    RATE_LIMITED = "rate_limited"
    INVALID = "invalid"
    UNKNOWN = "unknown"
    ERROR = "error"


class CheckMethod(StrEnum):
    """Protocol used to determine the domain status."""

    RDAP = "rdap"
    WHOIS = "whois"
    DNS = "dns"
    VALIDATION = "validation"


@dataclass(frozen=True, slots=True)
class DnsSnapshot:
    """Lightweight DNS resolution snapshot for a domain."""

    resolved: bool
    a_records: tuple[str, ...] = ()
    aaaa_records: tuple[str, ...] = ()
    latency_ms: float = 0.0
    error: str | None = None

    @property
    def has_records(self) -> bool:
        return bool(self.a_records or self.aaaa_records)

    def to_dict(self) -> dict[str, Any]:
        return {
            "resolved": self.resolved,
            "has_records": self.has_records,
            "a_records": list(self.a_records),
            "aaaa_records": list(self.aaaa_records),
            "latency_ms": round(self.latency_ms, 2),
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class WhoisMetadata:
    """Structured registration metadata parsed from RDAP or WHOIS responses."""

    registrar: str | None = None
    holder: str | None = None
    created_at: datetime | None = None
    expires_at: datetime | None = None
    updated_at: datetime | None = None
    nameservers: tuple[str, ...] = ()
    statuses: tuple[str, ...] = ()
    dnssec_signed: bool | None = None
    raw_source: str | None = None

    def days_until_expiry(self, *, now: datetime | None = None) -> int | None:
        """Return integer days remaining until expiration (negative if expired)."""
        if self.expires_at is None:
            return None
        ref = now or datetime.now(UTC)
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=UTC)
        delta = exp - ref
        return int(delta.total_seconds() // 86400)

    def is_expiring_soon(self, *, within_days: int = 30, now: datetime | None = None) -> bool:
        days = self.days_until_expiry(now=now)
        return days is not None and 0 <= days <= within_days

    def to_dict(self) -> dict[str, Any]:
        return {
            "registrar": self.registrar,
            "holder": self.holder,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "days_until_expiry": self.days_until_expiry(),
            "nameservers": list(self.nameservers),
            "statuses": list(self.statuses),
            "dnssec_signed": self.dnssec_signed,
            "raw_source": self.raw_source,
        }


@dataclass(frozen=True, slots=True)
class DomainReport:
    """Complete result of scouting a single domain."""

    domain: str
    ascii_domain: str
    tld: str
    status: DomainStatus
    method: CheckMethod
    endpoint: str | None = None
    metadata: WhoisMetadata | None = None
    dns: DnsSnapshot | None = None
    latency_ms: float = 0.0
    checked_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    error: str | None = None

    @property
    def is_available(self) -> bool:
        return self.status is DomainStatus.AVAILABLE

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "ascii_domain": self.ascii_domain,
            "tld": self.tld,
            "status": self.status.value,
            "available": self.is_available,
            "method": self.method.value,
            "endpoint": self.endpoint,
            "metadata": self.metadata.to_dict() if self.metadata else None,
            "dns": self.dns.to_dict() if self.dns else None,
            "latency_ms": round(self.latency_ms, 2),
            "checked_at": self.checked_at.isoformat(),
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class BulkSummary:
    """Aggregated summary of a bulk domain availability scan."""

    reports: tuple[DomainReport, ...]
    duration_ms: float

    @property
    def total(self) -> int:
        return len(self.reports)

    @property
    def available(self) -> int:
        return sum(1 for r in self.reports if r.status is DomainStatus.AVAILABLE)

    @property
    def registered(self) -> int:
        return sum(1 for r in self.reports if r.status is DomainStatus.REGISTERED)

    @property
    def reserved(self) -> int:
        return sum(1 for r in self.reports if r.status is DomainStatus.RESERVED)

    @property
    def rate_limited(self) -> int:
        return sum(1 for r in self.reports if r.status is DomainStatus.RATE_LIMITED)

    @property
    def invalid(self) -> int:
        return sum(1 for r in self.reports if r.status is DomainStatus.INVALID)

    @property
    def errors(self) -> int:
        return sum(1 for r in self.reports if r.status is DomainStatus.ERROR)

    @property
    def unknown(self) -> int:
        return sum(1 for r in self.reports if r.status is DomainStatus.UNKNOWN)

    @property
    def available_domains(self) -> tuple[str, ...]:
        return tuple(r.domain for r in self.reports if r.status is DomainStatus.AVAILABLE)

    def expiring_soon(self, *, within_days: int = 30, now: datetime | None = None) -> tuple[DomainReport, ...]:
        return tuple(
            r
            for r in self.reports
            if r.metadata is not None and r.metadata.is_expiring_soon(within_days=within_days, now=now)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "total": self.total,
                "available": self.available,
                "registered": self.registered,
                "reserved": self.reserved,
                "rate_limited": self.rate_limited,
                "invalid": self.invalid,
                "unknown": self.unknown,
                "errors": self.errors,
                "duration_ms": round(self.duration_ms, 2),
                "available_domains": list(self.available_domains),
            },
            "reports": [r.to_dict() for r in self.reports],
        }


@dataclass(frozen=True, slots=True)
class BrandCandidate:
    """A generated brandable domain candidate with heuristic quality score."""

    domain: str
    label: str
    tld: str
    pattern: str
    score: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "label": self.label,
            "tld": self.tld,
            "pattern": self.pattern,
            "score": self.score,
        }


@dataclass(frozen=True, slots=True)
class ScoutConfig:
    """Configuration options for DomainScout."""

    timeout: float = 8.0
    max_concurrency: int = 10
    per_host_delay: float = 0.35
    irnic_delay: float = 0.75
    retries: int = 1
    retry_backoff: float = 1.0
    check_dns: bool = False
    use_rdap_bootstrap: bool = False
    user_agent: str = "tldscout/0.1.0 (+https://github.com/mrhamidrezam/tldscout)"

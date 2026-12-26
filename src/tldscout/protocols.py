"""RDAP (RFC 7480/9083), WHOIS (RFC 3912 + IRNIC .ir), and DNS protocol transports & parsers."""

from __future__ import annotations

import asyncio
import json
import re
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from tldscout.models import DnsSnapshot, DomainStatus, WhoisMetadata

# Patterns indicating an available (unregistered) domain in WHOIS responses.
_WHOIS_AVAILABLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"%ERROR:101:\s*no entries found", re.IGNORECASE),
    re.compile(r"no match for", re.IGNORECASE),
    re.compile(r"^not found\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"domain not found", re.IGNORECASE),
    re.compile(r"no data found", re.IGNORECASE),
    re.compile(r"no entries found", re.IGNORECASE),
    re.compile(r"status:\s*free\b", re.IGNORECASE),
    re.compile(r"status:\s*available\b", re.IGNORECASE),
    re.compile(r"is free\b", re.IGNORECASE),
    re.compile(r"the queried object does not exist", re.IGNORECASE),
    re.compile(r"no object found", re.IGNORECASE),
    re.compile(r"domain status:\s*no object found", re.IGNORECASE),
    re.compile(r"object does not exist", re.IGNORECASE),
    re.compile(r"no such domain", re.IGNORECASE),
)

_WHOIS_RESERVED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"reserved by registry", re.IGNORECASE),
    re.compile(r"domain is reserved", re.IGNORECASE),
    re.compile(r"status:\s*reserved\b", re.IGNORECASE),
    re.compile(r"registration of this domain is restricted", re.IGNORECASE),
    re.compile(r"not available for registration", re.IGNORECASE),
)

_WHOIS_RATE_LIMIT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"%ERROR:201", re.IGNORECASE),
    re.compile(r"access control limit", re.IGNORECASE),
    re.compile(r"quota exceeded", re.IGNORECASE),
    re.compile(r"rate limit", re.IGNORECASE),
    re.compile(r"too many requests", re.IGNORECASE),
    re.compile(r"exceeded the maximum", re.IGNORECASE),
    re.compile(r"limit exceeded", re.IGNORECASE),
)

_WHOIS_REGISTERED_HINTS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^domain:\s*\S+", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^domain name:\s*\S+", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^nserver:\s*\S+", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^name server:\s*\S+", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^registrar:\s*\S+", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^holder-c:\s*\S+", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^status:\s*connect\b", re.IGNORECASE | re.MULTILINE),
)

_DATE_FORMATS: tuple[str, ...] = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%d-%b-%Y",
    "%Y.%m.%d",
    "%d.%m.%Y",
    "%Y/%m/%d",
)


def parse_datetime_flexible(raw: str | None) -> datetime | None:
    """Parse ISO-8601 and common WHOIS date strings into UTC-aware datetimes."""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None

    # Strip trailing parentheticals or trailing 'UTC'/'GMT' labels
    text = re.sub(r"\s*\(.*?\)\s*$", "", text).strip()
    if text.endswith(" UTC"):
        text = text[:-4].strip() + "Z"
    elif text.endswith(" GMT"):
        text = text[:-4].strip() + "Z"

    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        pass

    for fmt in _DATE_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


@dataclass(frozen=True, slots=True)
class RdapRawResponse:
    """Raw HTTP response returned by an RDAP transport."""

    status_code: int
    body: str
    retry_after: float | None = None
    url: str = ""


class RdapTransport(Protocol):
    async def fetch(self, url: str, *, timeout: float, user_agent: str) -> RdapRawResponse: ...


class WhoisTransport(Protocol):
    async def query(self, host: str, port: int, query_text: str, *, timeout: float) -> str: ...


class DnsTransport(Protocol):
    async def resolve(self, ascii_domain: str, *, timeout: float) -> DnsSnapshot: ...


class DefaultRdapTransport:
    """Standard-library async RDAP HTTP transport backed by urllib in a worker thread."""

    async def fetch(self, url: str, *, timeout: float, user_agent: str) -> RdapRawResponse:
        return await asyncio.to_thread(self._fetch_sync, url, timeout, user_agent)

    @staticmethod
    def _fetch_sync(url: str, timeout: float, user_agent: str) -> RdapRawResponse:
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/rdap+json, application/json",
                "User-Agent": user_agent,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return RdapRawResponse(status_code=resp.status, body=body, url=resp.geturl())
        except urllib.error.HTTPError as exc:
            retry_header = exc.headers.get("Retry-After") if exc.headers else None
            retry_after: float | None = None
            if retry_header and retry_header.isdigit():
                retry_after = float(retry_header)
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                body = ""
            return RdapRawResponse(status_code=exc.code, body=body, retry_after=retry_after, url=url)


class DefaultWhoisTransport:
    """Standard-library async TCP WHOIS (RFC 3912) transport."""

    async def query(self, host: str, port: int, query_text: str, *, timeout: float) -> str:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write((query_text + "\r\n").encode("utf-8"))
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            chunks: list[bytes] = []
            while True:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        return b"".join(chunks).decode("utf-8", errors="replace")


class DefaultDnsTransport:
    """Standard-library async DNS A/AAAA resolver."""

    async def resolve(self, ascii_domain: str, *, timeout: float) -> DnsSnapshot:
        started = time.perf_counter()
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(ascii_domain, None, type=socket.SOCK_STREAM),
                timeout=timeout,
            )
            a_records = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
            aaaa_records = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})
            elapsed = (time.perf_counter() - started) * 1000.0
            return DnsSnapshot(
                resolved=True,
                a_records=tuple(a_records),
                aaaa_records=tuple(aaaa_records),
                latency_ms=elapsed,
            )
        except socket.gaierror as exc:
            elapsed = (time.perf_counter() - started) * 1000.0
            return DnsSnapshot(resolved=False, latency_ms=elapsed, error=str(exc))
        except TimeoutError:
            elapsed = (time.perf_counter() - started) * 1000.0
            return DnsSnapshot(resolved=False, latency_ms=elapsed, error="DNS resolution timed out")


def _extract_vcard_fn(vcard_array: Any) -> str | None:
    """Extract the formatted name ('fn') from an RDAP jCard vcardArray."""
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return None
    entries = vcard_array[1]
    if not isinstance(entries, list):
        return None
    for item in entries:
        if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == "fn":
            val = item[3]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def parse_rdap_response(resp: RdapRawResponse) -> tuple[DomainStatus, WhoisMetadata | None, str | None]:
    """Parse an RDAP HTTP response into ``(status, metadata, error)``."""
    if resp.status_code == 404:
        return DomainStatus.AVAILABLE, None, None
    if resp.status_code == 429:
        return DomainStatus.RATE_LIMITED, None, "RDAP server returned HTTP 429 Too Many Requests"
    if resp.status_code in (400, 422):
        return DomainStatus.INVALID, None, f"RDAP rejected domain query (HTTP {resp.status_code})"
    if resp.status_code != 200:
        return DomainStatus.ERROR, None, f"Unexpected RDAP HTTP status {resp.status_code}"

    try:
        data = json.loads(resp.body)
    except json.JSONDecodeError as exc:
        return DomainStatus.ERROR, None, f"Invalid RDAP JSON payload: {exc}"

    if not isinstance(data, dict):
        return DomainStatus.ERROR, None, "Unexpected RDAP payload format"

    statuses = tuple(str(s) for s in data.get("status", []) if isinstance(s, str))
    lowered_statuses = {s.lower() for s in statuses}
    if any("reserved" in s for s in lowered_statuses):
        return DomainStatus.RESERVED, WhoisMetadata(statuses=statuses, raw_source="RDAP"), None

    registrar: str | None = None
    holder: str | None = None
    for entity in data.get("entities", []):
        if not isinstance(entity, dict):
            continue
        roles = {str(r).lower() for r in entity.get("roles", [])}
        name = _extract_vcard_fn(entity.get("vcardArray"))
        if "registrar" in roles and not registrar:
            registrar = name or entity.get("handle")
        if ("registrant" in roles or "administrative" in roles) and not holder:
            holder = name or entity.get("handle")

    created_at: datetime | None = None
    expires_at: datetime | None = None
    updated_at: datetime | None = None
    for event in data.get("events", []):
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        dt = parse_datetime_flexible(event.get("eventDate"))
        if dt is None:
            continue
        if action in ("registration", "registered"):
            created_at = dt
        elif action in ("expiration", "expired"):
            expires_at = dt
        elif action in ("last changed", "last update of rdap database") and updated_at is None:
            updated_at = dt

    nameservers: list[str] = []
    for ns in data.get("nameservers", []):
        if isinstance(ns, dict):
            ldh = ns.get("ldhName")
            if isinstance(ldh, str) and ldh.strip():
                nameservers.append(ldh.strip().lower().rstrip("."))

    dnssec_signed: bool | None = None
    secure_dns = data.get("secureDNS")
    if isinstance(secure_dns, dict) and "delegationSigned" in secure_dns:
        dnssec_signed = bool(secure_dns["delegationSigned"])

    metadata = WhoisMetadata(
        registrar=registrar,
        holder=holder,
        created_at=created_at,
        expires_at=expires_at,
        updated_at=updated_at,
        nameservers=tuple(dict.fromkeys(nameservers)),
        statuses=statuses,
        dnssec_signed=dnssec_signed,
        raw_source="RDAP",
    )
    return DomainStatus.REGISTERED, metadata, None


def format_whois_query(ascii_domain: str, dialect: str) -> str:
    """Build the wire query string appropriate for a specific WHOIS server dialect."""
    if dialect == "denic":
        return f"-T dn,ace {ascii_domain}"
    if dialect == "verisign":
        return f"domain {ascii_domain}"
    return ascii_domain


def parse_whois_response(raw_text: str, *, dialect: str = "generic") -> tuple[DomainStatus, WhoisMetadata | None, str | None]:
    """Parse raw WHOIS output (with native IRNIC `.ir` support) into ``(status, metadata, error)``."""
    text = raw_text.strip()
    if not text:
        return DomainStatus.UNKNOWN, None, "Empty WHOIS response"

    for pat in _WHOIS_RATE_LIMIT_PATTERNS:
        if pat.search(text):
            return DomainStatus.RATE_LIMITED, None, "WHOIS server rate limit reached"

    for pat in _WHOIS_RESERVED_PATTERNS:
        if pat.search(text):
            return DomainStatus.RESERVED, WhoisMetadata(raw_source="WHOIS"), None

    for pat in _WHOIS_AVAILABLE_PATTERNS:
        if pat.search(text):
            return DomainStatus.AVAILABLE, None, None

    if dialect == "irnic":
        return _parse_irnic_record(text)

    return _parse_generic_whois_record(text)


def _parse_irnic_record(text: str) -> tuple[DomainStatus, WhoisMetadata | None, str | None]:
    """Parse IRNIC (whois.nic.ir) structured key-value output."""
    if not re.search(r"^domain:\s*\S+", text, re.IGNORECASE | re.MULTILINE):
        return DomainStatus.UNKNOWN, None, "Unrecognized IRNIC response format"

    nameservers: list[str] = []
    holder: str | None = None
    holder_org: str | None = None
    holder_person: str | None = None
    holder_remark: str | None = None
    expires_at: datetime | None = None
    updated_at: datetime | None = None
    statuses: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("%"):
            continue
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if not val:
            continue

        if key == "nserver":
            ns = val.split()[0].lower().rstrip(".")
            nameservers.append(ns)
        elif key == "expire-date":
            expires_at = parse_datetime_flexible(val)
        elif key == "last-updated":
            updated_at = parse_datetime_flexible(val)
        elif key == "holder-c" and holder is None:
            holder = val
        elif key == "org" and holder_org is None:
            holder_org = val
        elif key == "person" and holder_person is None:
            holder_person = val
        elif key == "remarks" and "(domain holder)" in val.lower() and holder_remark is None:
            holder_remark = re.sub(r"^\(Domain Holder\)\s*", "", val, flags=re.IGNORECASE).strip()
        elif key == "status":
            statuses.append(val)

    resolved_holder = holder_org or holder_remark or holder_person or holder
    metadata = WhoisMetadata(
        registrar="IRNIC (nic.ir)",
        holder=resolved_holder,
        created_at=None,
        expires_at=expires_at,
        updated_at=updated_at,
        nameservers=tuple(dict.fromkeys(nameservers)),
        statuses=tuple(dict.fromkeys(statuses)),
        raw_source="IRNIC",
    )
    return DomainStatus.REGISTERED, metadata, None


def _parse_generic_whois_record(text: str) -> tuple[DomainStatus, WhoisMetadata | None, str | None]:
    """Parse standard RFC 3912 WHOIS records (Verisign, PIR, DENIC, Nominet, etc.)."""
    is_registered = any(pat.search(text) for pat in _WHOIS_REGISTERED_HINTS)
    if not is_registered:
        return DomainStatus.UNKNOWN, None, "Could not classify WHOIS response"

    registrar: str | None = None
    holder: str | None = None
    created_at: datetime | None = None
    expires_at: datetime | None = None
    updated_at: datetime | None = None
    nameservers: list[str] = []
    statuses: list[str] = []
    dnssec_signed: bool | None = None

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("%", "#", ">")):
            continue
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if not val:
            continue

        if key in ("registrar", "sponsoring registrar") and registrar is None:
            registrar = val
        elif key in ("registrant organization", "registrant name", "holder") and holder is None:
            holder = val
        elif key in ("creation date", "created", "created on", "registered on") and created_at is None:
            created_at = parse_datetime_flexible(val)
        elif key in (
            "registry expiry date",
            "registrar registration expiration date",
            "expiration date",
            "expiry date",
            "paid-till",
            "expires on",
        ) and expires_at is None:
            expires_at = parse_datetime_flexible(val)
        elif key in ("updated date", "last updated", "changed") and updated_at is None:
            updated_at = parse_datetime_flexible(val)
        elif key in ("name server", "nserver", "nameserver"):
            ns = val.split()[0].lower().rstrip(".")
            if "." in ns:
                nameservers.append(ns)
        elif key in ("domain status", "status"):
            statuses.append(val.split()[0])
        elif key == "dnssec":
            low = val.lower()
            if "unsigned" in low:
                dnssec_signed = False
            elif "signed" in low:
                dnssec_signed = True

    metadata = WhoisMetadata(
        registrar=registrar,
        holder=holder,
        created_at=created_at,
        expires_at=expires_at,
        updated_at=updated_at,
        nameservers=tuple(dict.fromkeys(nameservers)),
        statuses=tuple(dict.fromkeys(statuses)),
        dnssec_signed=dnssec_signed,
        raw_source="WHOIS",
    )
    return DomainStatus.REGISTERED, metadata, None

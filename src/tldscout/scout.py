"""Async and sync DomainScout orchestration engine with polite per-host rate limiting."""

from __future__ import annotations

import asyncio
import time
import urllib.parse
from collections.abc import AsyncIterator, Callable, Sequence

from tldscout.domain import DomainValidationError, expand_targets, parse_domain
from tldscout.generator import generate_candidates
from tldscout.models import (
    BrandCandidate,
    BulkSummary,
    CheckMethod,
    DnsSnapshot,
    DomainReport,
    DomainStatus,
    ScoutConfig,
    WhoisMetadata,
)
from tldscout.protocols import (
    DefaultDnsTransport,
    DefaultRdapTransport,
    DefaultWhoisTransport,
    DnsTransport,
    RdapTransport,
    WhoisTransport,
    format_whois_query,
    parse_rdap_response,
    parse_whois_response,
)
from tldscout.registry import TldEndpoint, TldRegistry


class _HostRateLimiter:
    """Polite per-host minimum-interval rate limiter to avoid registry bans (especially IRNIC)."""

    def __init__(self, *, default_delay: float, irnic_delay: float) -> None:
        self._default_delay = max(0.0, default_delay)
        self._irnic_delay = max(0.0, irnic_delay)
        self._locks: dict[str, asyncio.Lock] = {}
        self._last_request: dict[str, float] = {}

    async def acquire(self, host: str) -> None:
        delay = self._irnic_delay if host.endswith("nic.ir") else self._default_delay
        if delay <= 0.0:
            return
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            last = self._last_request.get(host)
            if last is not None:
                wait = delay - (now - last)
                if wait > 0:
                    await asyncio.sleep(wait)
            self._last_request[host] = time.monotonic()


class DomainScout:
    """High-performance, rate-limited async domain availability & RDAP/WHOIS/DNS scout."""

    def __init__(
        self,
        *,
        config: ScoutConfig | None = None,
        registry: TldRegistry | None = None,
        rdap_transport: RdapTransport | None = None,
        whois_transport: WhoisTransport | None = None,
        dns_transport: DnsTransport | None = None,
    ) -> None:
        self.config = config or ScoutConfig()
        self.registry = registry or TldRegistry()
        self._rdap = rdap_transport or DefaultRdapTransport()
        self._whois = whois_transport or DefaultWhoisTransport()
        self._dns = dns_transport or DefaultDnsTransport()
        self._limiter = _HostRateLimiter(
            default_delay=self.config.per_host_delay,
            irnic_delay=self.config.irnic_delay,
        )
        self._bootstrap_initialized = False

    def _ensure_bootstrap(self) -> None:
        if self.config.use_rdap_bootstrap and not self._bootstrap_initialized:
            self._bootstrap_initialized = True
            try:
                self.registry.load_iana_bootstrap(timeout=self.config.timeout)
            except Exception:
                # Non-fatal: built-in 55+ TLD registry and WHOIS fallbacks still work offline.
                pass

    async def check(self, raw_domain: str, *, check_dns: bool | None = None) -> DomainReport:
        """Check availability and registration metadata for a single domain."""
        started = time.perf_counter()
        use_dns = self.config.check_dns if check_dns is None else check_dns

        try:
            parsed = parse_domain(raw_domain)
        except DomainValidationError as exc:
            elapsed = (time.perf_counter() - started) * 1000.0
            return DomainReport(
                domain=raw_domain.strip(),
                ascii_domain=raw_domain.strip(),
                tld="",
                status=DomainStatus.INVALID,
                method=CheckMethod.VALIDATION,
                latency_ms=elapsed,
                error=str(exc),
            )

        if self.config.use_rdap_bootstrap and not self._bootstrap_initialized:
            await asyncio.to_thread(self._ensure_bootstrap)

        endpoint = self.registry.lookup(parsed.tld, parsed.root_tld)
        dns_task: asyncio.Task[DnsSnapshot] | None = None
        if use_dns:
            dns_task = asyncio.create_task(
                self._dns.resolve(parsed.ascii_domain, timeout=self.config.timeout)
            )

        status, method, ep_label, metadata, error = await self._probe_domain(parsed.ascii_domain, endpoint)
        dns_snapshot = await dns_task if dns_task is not None else None
        elapsed = (time.perf_counter() - started) * 1000.0

        return DomainReport(
            domain=parsed.domain,
            ascii_domain=parsed.ascii_domain,
            tld=parsed.tld,
            status=status,
            method=method,
            endpoint=ep_label,
            metadata=metadata,
            dns=dns_snapshot,
            latency_ms=elapsed,
            error=error,
        )

    async def _probe_domain(
        self,
        ascii_domain: str,
        endpoint: TldEndpoint,
    ) -> tuple[DomainStatus, CheckMethod, str | None, WhoisMetadata | None, str | None]:
        rdap_error: str | None = None

        if endpoint.rdap_url:
            rdap_url = f"{endpoint.rdap_url.rstrip('/')}/domain/{ascii_domain}"
            rdap_host = urllib.parse.urlparse(rdap_url).netloc.lower()
            status, metadata, err = await self._query_rdap_with_retry(rdap_url, rdap_host)
            if status in (
                DomainStatus.AVAILABLE,
                DomainStatus.REGISTERED,
                DomainStatus.RESERVED,
                DomainStatus.INVALID,
            ):
                return status, CheckMethod.RDAP, rdap_url, metadata, err
            rdap_error = err

        if endpoint.whois_host:
            status, metadata, err = await self._query_whois_with_retry(
                endpoint.whois_host,
                endpoint.whois_port,
                ascii_domain,
                endpoint.dialect,
            )
            if status is not DomainStatus.ERROR or rdap_error is None:
                return status, CheckMethod.WHOIS, endpoint.whois_host, metadata, err
            return status, CheckMethod.WHOIS, endpoint.whois_host, metadata, f"RDAP: {rdap_error}; WHOIS: {err}"

        return DomainStatus.ERROR, CheckMethod.RDAP, endpoint.rdap_url, None, rdap_error or "No endpoint configured"

    async def _query_rdap_with_retry(
        self,
        url: str,
        host: str,
    ) -> tuple[DomainStatus, WhoisMetadata | None, str | None]:
        attempts = max(1, self.config.retries + 1)
        last_status = DomainStatus.ERROR
        last_error: str | None = None

        for attempt in range(attempts):
            await self._limiter.acquire(host)
            try:
                raw = await self._rdap.fetch(
                    url,
                    timeout=self.config.timeout,
                    user_agent=self.config.user_agent,
                )
            except Exception as exc:
                last_status = DomainStatus.ERROR
                last_error = f"RDAP request failed: {exc}"
                if attempt + 1 < attempts:
                    await asyncio.sleep(self.config.retry_backoff * (attempt + 1))
                continue

            status, metadata, error = parse_rdap_response(raw)
            if status is DomainStatus.RATE_LIMITED and attempt + 1 < attempts:
                wait = min(raw.retry_after or (self.config.retry_backoff * (attempt + 1)), 5.0)
                await asyncio.sleep(wait)
                last_status, last_error = status, error
                continue
            return status, metadata, error

        return last_status, None, last_error

    async def _query_whois_with_retry(
        self,
        host: str,
        port: int,
        ascii_domain: str,
        dialect: str,
    ) -> tuple[DomainStatus, WhoisMetadata | None, str | None]:
        attempts = max(1, self.config.retries + 1)
        query_text = format_whois_query(ascii_domain, dialect)
        last_status = DomainStatus.ERROR
        last_error: str | None = None

        for attempt in range(attempts):
            await self._limiter.acquire(host)
            try:
                raw_text = await self._whois.query(host, port, query_text, timeout=self.config.timeout)
            except Exception as exc:
                last_status = DomainStatus.ERROR
                last_error = f"WHOIS query failed ({host}): {exc}"
                if attempt + 1 < attempts:
                    await asyncio.sleep(self.config.retry_backoff * (attempt + 1))
                continue

            status, metadata, error = parse_whois_response(raw_text, dialect=dialect)
            if status is DomainStatus.RATE_LIMITED and attempt + 1 < attempts:
                await asyncio.sleep(self.config.retry_backoff * (attempt + 1))
                last_status, last_error = status, error
                continue
            return status, metadata, error

        return last_status, None, last_error

    async def check_bulk(
        self,
        domains: Sequence[str],
        *,
        tlds: Sequence[str] | None = None,
        check_dns: bool | None = None,
        on_result: Callable[[DomainReport], None] | None = None,
    ) -> BulkSummary:
        """Concurrently check multiple domains while preserving input order."""
        started = time.perf_counter()
        targets = expand_targets(list(domains), list(tlds) if tlds else None)
        if not targets:
            return BulkSummary(reports=(), duration_ms=0.0)

        sem = asyncio.Semaphore(max(1, self.config.max_concurrency))
        ordered_results: list[DomainReport | None] = [None] * len(targets)

        async def _worker(index: int, target: str) -> None:
            async with sem:
                report = await self.check(target, check_dns=check_dns)
            ordered_results[index] = report
            if on_result is not None:
                on_result(report)

        await asyncio.gather(*(_worker(idx, dom) for idx, dom in enumerate(targets)))
        final_reports = tuple(r for r in ordered_results if r is not None)
        elapsed = (time.perf_counter() - started) * 1000.0
        return BulkSummary(reports=final_reports, duration_ms=elapsed)

    async def iter_check(
        self,
        domains: Sequence[str],
        *,
        tlds: Sequence[str] | None = None,
        check_dns: bool | None = None,
    ) -> AsyncIterator[DomainReport]:
        """Stream ``DomainReport`` objects as soon as each check completes."""
        targets = expand_targets(list(domains), list(tlds) if tlds else None)
        if not targets:
            return

        sem = asyncio.Semaphore(max(1, self.config.max_concurrency))

        async def _worker(target: str) -> DomainReport:
            async with sem:
                return await self.check(target, check_dns=check_dns)

        tasks = [asyncio.create_task(_worker(dom)) for dom in targets]
        for coro in asyncio.as_completed(tasks):
            yield await coro


def check_domain(
    domain: str,
    *,
    config: ScoutConfig | None = None,
    check_dns: bool | None = None,
) -> DomainReport:
    """Synchronous convenience wrapper to check a single domain."""
    scout = DomainScout(config=config)
    return asyncio.run(scout.check(domain, check_dns=check_dns))


def check_domains(
    domains: Sequence[str],
    *,
    tlds: Sequence[str] | None = None,
    config: ScoutConfig | None = None,
    check_dns: bool | None = None,
) -> BulkSummary:
    """Synchronous convenience wrapper to check multiple domains concurrently."""
    scout = DomainScout(config=config)
    return asyncio.run(scout.check_bulk(domains, tlds=tlds, check_dns=check_dns))


def suggest_and_check(
    seeds: Sequence[str],
    *,
    tlds: str | Sequence[str] = "startup",
    style: str = "hybrid",
    limit: int = 20,
    config: ScoutConfig | None = None,
) -> tuple[list[BrandCandidate], BulkSummary]:
    """Generate brandable domain candidates and immediately check their availability."""
    candidates = generate_candidates(seeds, tlds=tlds, style=style, limit=limit)
    summary = check_domains([c.domain for c in candidates], config=config)
    return candidates, summary

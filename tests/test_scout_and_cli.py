"""Deterministic offline tests for DomainScout orchestration, formatters, and CLI."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from tldscout.cli import main as cli_main
from tldscout.formatters import (
    format_candidates_table,
    format_csv,
    format_dossier,
    format_json,
    format_markdown,
    format_table,
)
from tldscout.generator import generate_candidates
from tldscout.models import CheckMethod, DnsSnapshot, DomainStatus, ScoutConfig
from tldscout.protocols import RdapRawResponse
from tldscout.scout import DomainScout


class FakeRdapTransport:
    def __init__(self, responses: dict[str, RdapRawResponse | list[RdapRawResponse] | Exception]) -> None:
        self._responses = responses
        self.calls: list[str] = []

    async def fetch(self, url: str, *, timeout: float, user_agent: str) -> RdapRawResponse:
        self.calls.append(url)
        domain = url.rsplit("/", 1)[-1]
        entry = self._responses.get(domain)
        if isinstance(entry, Exception):
            raise entry
        if isinstance(entry, list):
            return entry.pop(0)
        if entry is None:
            return RdapRawResponse(404, "{}")
        return entry


class FakeWhoisTransport:
    def __init__(self, responses: dict[str, str | Exception]) -> None:
        self._responses = responses
        self.calls: list[tuple[str, str]] = []

    async def query(self, host: str, port: int, query_text: str, *, timeout: float) -> str:
        self.calls.append((host, query_text))
        domain = query_text.split()[-1]
        entry = self._responses.get(domain)
        if isinstance(entry, Exception):
            raise entry
        if entry is None:
            return "%ERROR:101: no entries found"
        return entry


class FakeDnsTransport:
    def __init__(self, mapping: dict[str, tuple[str, ...]]) -> None:
        self._mapping = mapping

    async def resolve(self, ascii_domain: str, *, timeout: float) -> DnsSnapshot:
        ips = self._mapping.get(ascii_domain, ())
        return DnsSnapshot(resolved=bool(ips), a_records=ips, latency_ms=1.5)


def _make_rdap_200(registrar: str, expires_iso: str) -> RdapRawResponse:
    body = json.dumps(
        {
            "ldhName": "REGISTERED.COM",
            "status": ["client transfer prohibited"],
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": expires_iso},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", registrar]]],
                }
            ],
            "nameservers": [{"ldhName": "ns1.example.net"}],
            "secureDNS": {"delegationSigned": True},
        }
    )
    return RdapRawResponse(200, body)


def test_scout_end_to_end_rdap_irnic_fallback_retry_and_dns() -> None:
    soon_expiry = (datetime.now(UTC) + timedelta(days=12)).strftime("%Y-%m-%dT00:00:00Z")

    rdap = FakeRdapTransport(
        {
            "taken.com": _make_rdap_200("Cloudflare, Inc.", soon_expiry),
            "freebrand.com": RdapRawResponse(404, "{}"),
            # Simulate RDAP 429 on first try then 404 available on retry
            "flaky.ai": [RdapRawResponse(429, "", retry_after=0.01), RdapRawResponse(404, "{}")],
            # Simulate RDAP network failure -> fallback to WHOIS
            "fallback.com": RuntimeError("connection reset"),
        }
    )
    whois = FakeWhoisTransport(
        {
            "nic.ir": "domain: nic.ir\norg: IPM IRNIC\nnserver: ns1.nic.ir\nexpire-date: 2029-01-01\n",
            "freeiran.ir": "%ERROR:101: no entries found\n",
            "fallback.com": "Domain Name: FALLBACK.COM\nRegistrar: Fallback Registrar\nName Server: ns1.fallback.com\n",
        }
    )
    dns = FakeDnsTransport({"taken.com": ("93.184.216.34",), "nic.ir": ("194.225.70.130",)})

    cfg = ScoutConfig(per_host_delay=0.0, irnic_delay=0.0, retries=1, retry_backoff=0.01, check_dns=True)
    scout = DomainScout(config=cfg, rdap_transport=rdap, whois_transport=whois, dns_transport=dns)

    targets = ["taken.com", "freebrand.com", "nic.ir", "freeiran.ir", "flaky.ai", "fallback.com", "invalid_domain"]
    summary = asyncio.run(scout.check_bulk(targets))

    assert summary.total == 7
    # Input order preserved
    assert [r.domain for r in summary.reports] == targets

    by_domain = {r.domain: r for r in summary.reports}
    assert by_domain["taken.com"].status is DomainStatus.REGISTERED
    assert by_domain["taken.com"].method is CheckMethod.RDAP
    assert by_domain["taken.com"].dns is not None and by_domain["taken.com"].dns.a_records == ("93.184.216.34",)

    assert by_domain["freebrand.com"].status is DomainStatus.AVAILABLE
    assert by_domain["nic.ir"].status is DomainStatus.REGISTERED
    assert by_domain["nic.ir"].method is CheckMethod.WHOIS
    assert by_domain["nic.ir"].metadata is not None and by_domain["nic.ir"].metadata.holder == "IPM IRNIC"

    assert by_domain["freeiran.ir"].status is DomainStatus.AVAILABLE
    assert by_domain["freeiran.ir"].method is CheckMethod.WHOIS

    assert by_domain["flaky.ai"].status is DomainStatus.AVAILABLE
    assert by_domain["fallback.com"].status is DomainStatus.REGISTERED
    assert by_domain["fallback.com"].method is CheckMethod.WHOIS

    assert by_domain["invalid_domain"].status is DomainStatus.INVALID
    assert by_domain["invalid_domain"].method is CheckMethod.VALIDATION

    assert summary.available == 3
    assert summary.registered == 3
    assert summary.invalid == 1
    assert set(summary.available_domains) == {"freebrand.com", "freeiran.ir", "flaky.ai"}

    expiring = summary.expiring_soon(within_days=30)
    assert len(expiring) == 1 and expiring[0].domain == "taken.com"

    # Test iter_check streaming
    async def _collect() -> list[str]:
        return [r.domain async for r in scout.iter_check(["freebrand.com", "freeiran.ir"])]

    streamed = asyncio.run(_collect())
    assert set(streamed) == {"freebrand.com", "freeiran.ir"}

    # Test all formatters
    tbl = format_table(summary, color=False)
    assert "freeiran.ir" in tbl and "AVAILABLE" in tbl
    tbl_avail = format_table(summary, color=False, only_available=True)
    assert "taken.com" not in tbl_avail and "freeiran.ir" in tbl_avail

    js = json.loads(format_json(summary))
    assert js["summary"]["available"] == 3
    assert len(js["reports"]) == 7

    csv_out = format_csv(summary)
    assert "domain,ascii_domain,tld,status" in csv_out
    assert "freeiran.ir" in csv_out

    md_out = format_markdown(summary)
    assert "| `nic.ir` | `REGISTERED`" in md_out

    dossier = format_dossier(by_domain["taken.com"], color=False)
    assert "Cloudflare, Inc." in dossier and "93.184.216.34" in dossier

    cands_tbl = format_candidates_table(generate_candidates(["pars"], tlds="com,ir", limit=5), color=False)
    assert "pars.com" in cands_tbl


def test_cli_subcommands_offline(tmp_path: Path, capsys: object) -> None:
    rdap = FakeRdapTransport({"brand.com": RdapRawResponse(404, "{}")})
    whois = FakeWhoisTransport({"brand.ir": "%ERROR:101: no entries found\n"})
    dns = FakeDnsTransport({})

    class OfflineScout(DomainScout):
        def __init__(self, *, config: ScoutConfig | None = None) -> None:
            cfg = config or ScoutConfig()
            fast_cfg = ScoutConfig(
                timeout=cfg.timeout,
                max_concurrency=cfg.max_concurrency,
                per_host_delay=0.0,
                irnic_delay=0.0,
                check_dns=cfg.check_dns,
            )
            super().__init__(
                config=fast_cfg,
                rdap_transport=rdap,
                whois_transport=whois,
                dns_transport=dns,
            )

    # 1. tlds --json
    assert cli_main(["tlds", "--json"]) == 0
    out_tlds = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert "iran" in out_tlds["presets"]

    # 2. check with JSON output
    assert cli_main(["check", "brand", "-t", "com,ir", "-f", "json"], scout_factory=OfflineScout) == 0
    out_check = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out_check["summary"]["available"] == 2

    # 3. bulk from file + CSV output file
    domains_file = tmp_path / "domains.txt"
    domains_file.write_text("# comment\nbrand.com\nbrand.ir\n", encoding="utf-8")
    csv_out_file = tmp_path / "out.csv"
    assert (
        cli_main(
            ["bulk", str(domains_file), "-f", "csv", "-o", str(csv_out_file)],
            scout_factory=OfflineScout,
        )
        == 0
    )
    assert "brand.ir" in csv_out_file.read_text(encoding="utf-8")

    # 4. bulk missing file returns 2
    assert cli_main(["bulk", str(tmp_path / "missing.txt")], scout_factory=OfflineScout) == 2
    capsys.readouterr()  # type: ignore[attr-defined]

    # 5. inspect single domain
    assert cli_main(["inspect", "brand.ir", "--json"], scout_factory=OfflineScout) == 0
    out_inspect = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out_inspect["status"] == "available"

    # 6. suggest offline (no --check)
    assert cli_main(["suggest", "pars", "pay", "-t", "iran", "-n", "6", "-f", "json"]) == 0
    out_suggest = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert len(out_suggest) == 6

"""Zero-dependency CLI interface for tldscout."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from tldscout import __version__
from tldscout.formatters import (
    format_candidates_table,
    format_csv,
    format_dossier,
    format_json,
    format_markdown,
    format_table,
    supports_color,
)
from tldscout.generator import generate_candidates
from tldscout.models import BulkSummary, ScoutConfig
from tldscout.registry import TLD_PRESETS, TldRegistry, resolve_tld_list
from tldscout.scout import DomainScout


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tldscout",
        description=(
            "Zero-dependency bulk domain availability checker, .ir (IRNIC) & global "
            "RDAP/WHOIS scout, DNS verifier, and brandable domain generator."
        ),
    )
    parser.add_argument("--version", action="version", version=f"tldscout {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # --- check ---
    p_check = sub.add_parser("check", help="Check availability of one or more domains or bare names")
    p_check.add_argument("targets", nargs="+", help="Domains (example.com, nic.ir) or bare names (parscloud)")
    p_check.add_argument(
        "-t",
        "--tlds",
        default="startup",
        help="TLD preset (iran, startup, global, devs, aiml, full) or comma-separated list (e.g. com,ir,ai)",
    )
    p_check.add_argument("-f", "--format", choices=["table", "json", "csv", "md"], default="table")
    p_check.add_argument("-a", "--available-only", action="store_true", help="Show only available domains")
    p_check.add_argument("--dns", action="store_true", help="Also run DNS A/AAAA resolution checks")
    p_check.add_argument("--bootstrap", action="store_true", help="Fetch live IANA RDAP bootstrap for exotic TLDs")
    p_check.add_argument("-c", "--concurrency", type=int, default=10, help="Maximum concurrent queries (default: 10)")
    p_check.add_argument("--timeout", type=float, default=8.0, help="Per-query timeout in seconds (default: 8.0)")
    p_check.add_argument("--delay", type=float, default=0.35, help="Per-host polite delay in seconds")
    p_check.add_argument("-o", "--output", type=Path, help="Write formatted output to a file")
    p_check.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    # --- bulk ---
    p_bulk = sub.add_parser("bulk", help="Check domains from a newline-delimited file (or '-' for stdin)")
    p_bulk.add_argument("source", help="Path to text file containing domains/names, or '-' for stdin")
    p_bulk.add_argument("-t", "--tlds", default="startup", help="TLD preset or CSV list for bare names")
    p_bulk.add_argument("-f", "--format", choices=["table", "json", "csv", "md"], default="table")
    p_bulk.add_argument("-a", "--available-only", action="store_true", help="Show only available domains")
    p_bulk.add_argument("--dns", action="store_true", help="Also run DNS A/AAAA resolution checks")
    p_bulk.add_argument("--bootstrap", action="store_true", help="Fetch live IANA RDAP bootstrap")
    p_bulk.add_argument("-c", "--concurrency", type=int, default=10)
    p_bulk.add_argument("--timeout", type=float, default=8.0)
    p_bulk.add_argument("--delay", type=float, default=0.35)
    p_bulk.add_argument("-o", "--output", type=Path, help="Write formatted output to a file")
    p_bulk.add_argument("--no-color", action="store_true")

    # --- inspect ---
    p_inspect = sub.add_parser("inspect", aliases=["whois"], help="Inspect detailed RDAP/WHOIS/DNS dossier for one domain")
    p_inspect.add_argument("domain", help="Domain name to inspect (e.g. nic.ir or example.com)")
    p_inspect.add_argument("--dns", action="store_true", default=True, help="Include DNS A/AAAA snapshot (default: on)")
    p_inspect.add_argument("--no-dns", dest="dns", action="store_false", help="Skip DNS lookup")
    p_inspect.add_argument("--json", dest="as_json", action="store_true", help="Output raw structured JSON")
    p_inspect.add_argument("--timeout", type=float, default=8.0)
    p_inspect.add_argument("--no-color", action="store_true")

    # --- suggest ---
    p_suggest = sub.add_parser("suggest", help="Generate ranked brandable domain names (and optionally check live)")
    p_suggest.add_argument("seeds", nargs="+", help="One or more brand keywords (e.g. pars pay)")
    p_suggest.add_argument("-t", "--tlds", default="startup", help="TLD preset or comma-separated list")
    p_suggest.add_argument("-s", "--style", choices=["hybrid", "startup", "iran"], default="hybrid")
    p_suggest.add_argument("-n", "--limit", type=int, default=20, help="Max candidates to generate (default: 20)")
    p_suggest.add_argument("--hyphens", action="store_true", help="Include hyphenated multi-seed compounds")
    p_suggest.add_argument("--check", action="store_true", help="Immediately check availability of generated candidates")
    p_suggest.add_argument("-a", "--available-only", action="store_true", help="When --check is set, show only available")
    p_suggest.add_argument("-f", "--format", choices=["table", "json", "csv", "md"], default="table")
    p_suggest.add_argument("-c", "--concurrency", type=int, default=8)
    p_suggest.add_argument("--timeout", type=float, default=8.0)
    p_suggest.add_argument("-o", "--output", type=Path)
    p_suggest.add_argument("--no-color", action="store_true")

    # --- tlds ---
    p_tlds = sub.add_parser("tlds", help="List built-in TLD presets and RDAP/WHOIS registry endpoints")
    p_tlds.add_argument("--json", dest="as_json", action="store_true", help="Output registry info as JSON")

    return parser


def _render_summary(
    summary: BulkSummary,
    *,
    fmt: str,
    color: bool,
    only_available: bool,
) -> str:
    if fmt == "json":
        return format_json(summary, only_available=only_available)
    if fmt == "csv":
        return format_csv(summary, only_available=only_available)
    if fmt == "md":
        return format_markdown(summary, only_available=only_available)
    return format_table(summary, color=color, only_available=only_available)


def _emit(text: str, output_path: Path | None) -> None:
    if output_path is not None:
        output_path.write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
    else:
        print(text)


def main(argv: Sequence[str] | None = None, *, scout_factory: type[DomainScout] = DomainScout) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "tlds":
        reg = TldRegistry()
        endpoints = reg.list_endpoints()
        if args.as_json:
            payload = {
                "presets": {k: list(v) for k, v in TLD_PRESETS.items()},
                "endpoints": [
                    {
                        "tld": e.tld,
                        "rdap_url": e.rdap_url,
                        "whois_host": e.whois_host,
                        "dialect": e.dialect,
                    }
                    for e in endpoints
                ],
            }
            print(json.dumps(payload, indent=2))
            return 0
        print("Built-in TLD Presets:")
        for name, tlds in TLD_PRESETS.items():
            print(f"  {name:<10} : {', '.join('.' + t for t in tlds)}")
        print(f"\nBuilt-in Registry Endpoints ({len(endpoints)} zones):")
        for ep in endpoints:
            proto = f"RDAP ({ep.rdap_url})" if ep.rdap_url else f"WHOIS ({ep.whois_host} [{ep.dialect}])"
            print(f"  .{ep.tld:<10} -> {proto}")
        return 0

    use_color = (not getattr(args, "no_color", False)) and supports_color()

    if args.command in ("inspect", "whois"):
        cfg = ScoutConfig(timeout=args.timeout, check_dns=args.dns)
        scout = scout_factory(config=cfg)
        report = asyncio.run(scout.check(args.domain, check_dns=args.dns))
        if args.as_json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(format_dossier(report, color=use_color))
        return 0

    if args.command == "check":
        tlds = resolve_tld_list(args.tlds)
        cfg = ScoutConfig(
            timeout=args.timeout,
            max_concurrency=args.concurrency,
            per_host_delay=args.delay,
            check_dns=args.dns,
            use_rdap_bootstrap=args.bootstrap,
        )
        scout = scout_factory(config=cfg)
        summary = asyncio.run(scout.check_bulk(args.targets, tlds=tlds))
        rendered = _render_summary(
            summary,
            fmt=args.format,
            color=use_color and args.output is None,
            only_available=args.available_only,
        )
        _emit(rendered, args.output)
        return 0

    if args.command == "bulk":
        if args.source == "-":
            raw_lines = sys.stdin.read().splitlines()
        else:
            src_path = Path(args.source)
            if not src_path.is_file():
                print(f"Error: input file not found: {src_path}", file=sys.stderr)
                return 2
            raw_lines = src_path.read_text(encoding="utf-8").splitlines()

        targets = [line.strip() for line in raw_lines if line.strip() and not line.strip().startswith("#")]
        tlds = resolve_tld_list(args.tlds)
        cfg = ScoutConfig(
            timeout=args.timeout,
            max_concurrency=args.concurrency,
            per_host_delay=args.delay,
            check_dns=args.dns,
            use_rdap_bootstrap=args.bootstrap,
        )
        scout = scout_factory(config=cfg)
        summary = asyncio.run(scout.check_bulk(targets, tlds=tlds))
        rendered = _render_summary(
            summary,
            fmt=args.format,
            color=use_color and args.output is None,
            only_available=args.available_only,
        )
        _emit(rendered, args.output)
        return 0

    if args.command == "suggest":
        candidates = generate_candidates(
            args.seeds,
            tlds=args.tlds,
            style=args.style,
            include_hyphens=args.hyphens,
            limit=args.limit,
        )
        if not args.check:
            if args.format == "json":
                rendered = json.dumps([c.to_dict() for c in candidates], indent=2, ensure_ascii=False)
            else:
                rendered = format_candidates_table(candidates, color=use_color and args.output is None)
            _emit(rendered, args.output)
            return 0

        cfg = ScoutConfig(timeout=args.timeout, max_concurrency=args.concurrency)
        scout = scout_factory(config=cfg)
        summary = asyncio.run(scout.check_bulk([c.domain for c in candidates]))
        rendered = _render_summary(
            summary,
            fmt=args.format,
            color=use_color and args.output is None,
            only_available=args.available_only,
        )
        _emit(rendered, args.output)
        return 0

    return 1

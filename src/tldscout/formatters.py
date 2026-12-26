"""Terminal table, JSON, CSV, Markdown, and detailed dossier formatters."""

from __future__ import annotations

import csv
import io
import json
import os
import sys
from collections.abc import Sequence

from tldscout.models import BrandCandidate, BulkSummary, DomainReport, DomainStatus

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_GREEN = "\033[32m"
_ANSI_RED = "\033[31m"
_ANSI_YELLOW = "\033[33m"
_ANSI_CYAN = "\033[36m"
_ANSI_MAGENTA = "\033[35m"

_STATUS_COLOR: dict[DomainStatus, str] = {
    DomainStatus.AVAILABLE: _ANSI_GREEN,
    DomainStatus.REGISTERED: _ANSI_RED,
    DomainStatus.RESERVED: _ANSI_MAGENTA,
    DomainStatus.RATE_LIMITED: _ANSI_YELLOW,
    DomainStatus.INVALID: _ANSI_YELLOW,
    DomainStatus.UNKNOWN: _ANSI_DIM,
    DomainStatus.ERROR: _ANSI_YELLOW,
}


def supports_color(stream: object | None = None) -> bool:
    """Return True if ANSI color output is appropriate for the target stream."""
    if os.environ.get("NO_COLOR") is not None:
        return False
    target = stream or sys.stdout
    isatty = getattr(target, "isatty", None)
    return bool(isatty and isatty())


def _paint(text: str, code: str, *, color: bool) -> str:
    if not color or not code:
        return text
    return f"{code}{text}{_ANSI_RESET}"


def _format_expiry(report: DomainReport) -> str:
    if report.metadata is None or report.metadata.expires_at is None:
        return "-"
    date_str = report.metadata.expires_at.strftime("%Y-%m-%d")
    days = report.metadata.days_until_expiry()
    if days is None:
        return date_str
    return f"{date_str} ({days}d)"


def _format_owner(report: DomainReport) -> str:
    if report.metadata is None:
        return report.error or "-"
    owner = report.metadata.registrar or report.metadata.holder or "-"
    return owner if len(owner) <= 32 else owner[:29] + "..."


def _filter_reports(summary: BulkSummary, *, only_available: bool) -> tuple[DomainReport, ...]:
    if not only_available:
        return summary.reports
    return tuple(r for r in summary.reports if r.status is DomainStatus.AVAILABLE)


def format_table(
    summary: BulkSummary,
    *,
    color: bool = True,
    only_available: bool = False,
) -> str:
    """Render a clean, aligned terminal table for bulk scan results."""
    reports = _filter_reports(summary, only_available=only_available)
    headers = ["DOMAIN", "STATUS", "PROTO", "REGISTRAR / DETAIL", "EXPIRES", "MS"]
    rows: list[list[str]] = []

    for r in reports:
        rows.append(
            [
                r.domain,
                r.status.value.upper(),
                r.method.value.upper(),
                _format_owner(r),
                _format_expiry(r),
                f"{r.latency_ms:.0f}",
            ]
        )

    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    lines: list[str] = []
    header_line = "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))
    lines.append(_paint(header_line, _ANSI_BOLD + _ANSI_CYAN, color=color))
    lines.append(_paint("  ".join("-" * w for w in widths), _ANSI_DIM, color=color))

    for report, row in zip(reports, rows, strict=True):
        padded = [row[i].ljust(widths[i]) for i in range(len(row))]
        padded[1] = _paint(padded[1], _STATUS_COLOR.get(report.status, ""), color=color)
        padded[5] = _paint(row[5].rjust(widths[5]), _ANSI_DIM, color=color)
        lines.append("  ".join(padded))

    if not rows:
        lines.append(_paint("(no matching domains)", _ANSI_DIM, color=color))

    summary_line = (
        f"Total: {summary.total} | "
        f"Available: {summary.available} | "
        f"Registered: {summary.registered} | "
        f"Errors: {summary.errors + summary.rate_limited} | "
        f"Elapsed: {summary.duration_ms:.0f}ms"
    )
    lines.append("")
    lines.append(_paint(summary_line, _ANSI_BOLD, color=color))
    return "\n".join(lines)


def format_json(summary: BulkSummary, *, indent: int = 2, only_available: bool = False) -> str:
    """Render scan results as formatted JSON."""
    payload = summary.to_dict()
    if only_available:
        payload["reports"] = [r for r in payload["reports"] if r["available"]]
    return json.dumps(payload, indent=indent, ensure_ascii=False)


def format_csv(summary: BulkSummary, *, only_available: bool = False) -> str:
    """Render scan results as RFC 4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "domain",
            "ascii_domain",
            "tld",
            "status",
            "method",
            "registrar",
            "holder",
            "expires_at",
            "days_until_expiry",
            "nameservers",
            "dns_a",
            "latency_ms",
            "error",
        ]
    )
    for r in _filter_reports(summary, only_available=only_available):
        meta = r.metadata
        writer.writerow(
            [
                r.domain,
                r.ascii_domain,
                r.tld,
                r.status.value,
                r.method.value,
                meta.registrar if meta and meta.registrar else "",
                meta.holder if meta and meta.holder else "",
                meta.expires_at.isoformat() if meta and meta.expires_at else "",
                meta.days_until_expiry() if meta and meta.days_until_expiry() is not None else "",
                ";".join(meta.nameservers) if meta else "",
                ";".join(r.dns.a_records) if r.dns else "",
                f"{r.latency_ms:.2f}",
                r.error or "",
            ]
        )
    return buf.getvalue()


def format_markdown(summary: BulkSummary, *, only_available: bool = False) -> str:
    """Render scan results as a GitHub-flavored Markdown table."""
    reports = _filter_reports(summary, only_available=only_available)
    lines = [
        "| Domain | Status | Protocol | Registrar / Detail | Expires | Latency |",
        "| --- | --- | --- | --- | --- | ---: |",
    ]
    for r in reports:
        badge = f"`{r.status.value.upper()}`"
        lines.append(
            f"| `{r.domain}` | {badge} | {r.method.value.upper()} | "
            f"{_format_owner(r).replace('|', '/')} | {_format_expiry(r)} | {r.latency_ms:.0f}ms |"
        )
    lines.append("")
    lines.append(
        f"> Scanned **{summary.total}** domains in **{summary.duration_ms:.0f}ms** — "
        f"**{summary.available}** available, **{summary.registered}** registered."
    )
    return "\n".join(lines)


def format_dossier(report: DomainReport, *, color: bool = True) -> str:
    """Render a detailed single-domain inspection report."""
    lines = [
        _paint(f"Domain Dossier: {report.domain}", _ANSI_BOLD + _ANSI_CYAN, color=color),
        f"  ASCII / Punycode : {report.ascii_domain}",
        f"  TLD              : .{report.tld}" if report.tld else "  TLD              : -",
        f"  Status           : {_paint(report.status.value.upper(), _STATUS_COLOR.get(report.status, ''), color=color)}",
        f"  Protocol         : {report.method.value.upper()}",
        f"  Endpoint         : {report.endpoint or '-'}",
        f"  Latency          : {report.latency_ms:.1f} ms",
    ]
    if report.metadata:
        m = report.metadata
        if m.registrar:
            lines.append(f"  Registrar        : {m.registrar}")
        if m.holder:
            lines.append(f"  Holder           : {m.holder}")
        if m.created_at:
            lines.append(f"  Created          : {m.created_at.strftime('%Y-%m-%d %H:%M UTC')}")
        if m.expires_at:
            lines.append(f"  Expires          : {_format_expiry(report)}")
        if m.updated_at:
            lines.append(f"  Updated          : {m.updated_at.strftime('%Y-%m-%d %H:%M UTC')}")
        if m.dnssec_signed is not None:
            lines.append(f"  DNSSEC           : {'signed' if m.dnssec_signed else 'unsigned'}")
        if m.nameservers:
            lines.append(f"  Nameservers      : {', '.join(m.nameservers)}")
        if m.statuses:
            lines.append(f"  EPP Statuses     : {', '.join(m.statuses)}")
    if report.dns:
        lines.append(f"  DNS Resolved     : {'yes' if report.dns.resolved else 'no'}")
        if report.dns.a_records:
            lines.append(f"  DNS A            : {', '.join(report.dns.a_records)}")
        if report.dns.aaaa_records:
            lines.append(f"  DNS AAAA         : {', '.join(report.dns.aaaa_records)}")
    if report.error:
        lines.append(f"  Error            : {_paint(report.error, _ANSI_YELLOW, color=color)}")
    return "\n".join(lines)


def format_candidates_table(candidates: Sequence[BrandCandidate], *, color: bool = True) -> str:
    """Render generated brandable domain candidates with scores."""
    headers = ["DOMAIN", "SCORE", "PATTERN", "TLD"]
    rows = [[c.domain, f"{c.score}/100", c.pattern, f".{c.tld}"] for c in candidates]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    lines = [
        _paint("  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))), _ANSI_BOLD + _ANSI_CYAN, color=color),
        _paint("  ".join("-" * w for w in widths), _ANSI_DIM, color=color),
    ]
    for c, row in zip(candidates, rows, strict=True):
        padded = [row[i].ljust(widths[i]) for i in range(len(row))]
        score_color = _ANSI_GREEN if c.score >= 75 else (_ANSI_CYAN if c.score >= 60 else _ANSI_DIM)
        padded[1] = _paint(padded[1], score_color, color=color)
        lines.append("  ".join(padded))
    return "\n".join(lines)

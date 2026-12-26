# tldscout

[![PyPI version](https://img.shields.io/pypi/v/tldscout?color=0ea5e9&label=PyPI)](https://pypi.org/project/tldscout/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-3b82f6)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10b981)](pyproject.toml)
[![CI](https://github.com/mrhamidrezam/tldscout/actions/workflows/ci.yml/badge.svg)](https://github.com/mrhamidrezam/tldscout/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-64748b)](LICENSE)

**Zero-dependency async bulk domain availability checker, `.ir` (IRNIC) & global RDAP/WHOIS scout, DNS verifier, and brandable startup name generator for Python 3.12+.**

Built for founders, domain hunters, DevOps teams, and Iranian & global developers who want fast, accurate `.ir` + `.com`/`.ai`/`.io`/`.dev` availability checks without brittle third-party scrapers or bloated dependency trees.

---

## Key Features

- **Native `.ir` (IRNIC) + Global RDAP/WHOIS Support**: First-class parsing for `whois.nic.ir` (`.ir`, `.co.ir`, `.ac.ir`, `.org.ir`, `.net.ir`, `.gov.ir`, `.id.ir`, `.sch.ir`) alongside modern **RFC 7480 / RFC 9083 RDAP** and **RFC 3912 WHOIS** across **60+ built-in TLDs** plus optional live IANA RDAP bootstrap (`data.iana.org/rdap/dns.json`).
- **Polite Async Concurrency**: Built-in per-host minimum-interval rate limiter (with stricter automatic pacing for `whois.nic.ir`), automatic RDAP → WHOIS fallback, and backoff retries on `429` / transient timeouts.
- **Persian & IDN Ready**: Cleans pasted URLs, converts Persian/Arabic digits (`۰-۹`), encodes Unicode/Persian IDNs to Punycode (`ایران.ir` → `xn--mgba3a4f16a.ir`), and enforces `.ir` 3-character minimum label rules.
- **Brandable Startup Name Generator**: Generates ranked permutations from keywords with `startup`, `iran`, and `hybrid` styles, domain hacks (`payir` → `pay.ir`, `parsio` → `pars.io`), vowel-drop contractions, and deterministic `0–100` brandability scores.
- **Zero External Dependencies**: Pure Python 3.12+ standard library (`asyncio`, `urllib`, `socket`, `dataclasses`, `argparse`), fully typed (`py.typed`), with clean `table`, `json`, `csv`, and `md` outputs.

---

## Architecture

```mermaid
flowchart LR
    A["CLI / Python SDK Input"] --> B["Domain Normalizer & IDNA Parser"]
    A --> G["Brandable Name Generator"]
    G --> B
    B --> C["TLD Registry (60+ Built-in + IANA Bootstrap)"]
    C --> D["Async DomainScout & Per-Host Rate Limiter"]
    D -->|".com / .io / .ai / .dev / ..."| E["RDAP Transport (RFC 9083)"]
    E -->|"Fallback on Error"| F["WHOIS Transport (RFC 3912)"]
    D -->|".ir / .co.ir / .de / ..."| F
    D -->|"Optional --dns"| H["Async DNS A/AAAA Resolver"]
    E & F & H --> I["BulkSummary & Formatters (Table / JSON / CSV / Markdown)"]
```

---

## Installation

```bash
pip install tldscout
```

Requires **Python 3.12+**. Zero third-party dependencies.

---

## CLI Quickstart

```bash
# Check a brand name across startup TLDs (.com, .ir, .io, .ai, .dev, .app, .co)
tldscout check parscloud --tlds startup

# Check specific Iranian & global domains with DNS A/AAAA cross-checks
tldscout check nic.ir digikala.ir mybrand.ir mybrand.ai --dns

# Generate 20 ranked Iranian/hybrid brandable names and check availability live
tldscout suggest pars pay --style hybrid --tlds com,ir,ai,io --limit 20 --check --available-only

# Bulk scan from a file and export to CSV or Markdown
tldscout bulk candidates.txt --tlds iran --format csv --output results.csv
tldscout bulk candidates.txt --format md --available-only

# Detailed single-domain dossier (RDAP / IRNIC WHOIS / DNS / Expiry)
tldscout inspect nic.ir
tldscout inspect example.com --json

# List all 60+ built-in TLD endpoints & presets
tldscout tlds
```

---

## Python SDK Usage

### Synchronous API

```python
from tldscout import check_domain, check_domains, generate_candidates

# Single domain inspection (.ir uses IRNIC WHOIS automatically)
report = check_domain("nic.ir", check_dns=True)
print(report.status, report.metadata.holder, report.metadata.nameservers)

# Bulk check bare names across multiple TLDs
summary = check_domains(["parscloud", "novapay"], tlds=["com", "ir", "ai", "io"])
print("Available:", summary.available_domains)
print("Expiring within 30d:", [r.domain for r in summary.expiring_soon(within_days=30)])

# Generate ranked startup & Persian brand candidates offline
for cand in generate_candidates(["pars", "pay"], tlds="iran", style="hybrid", limit=10):
    print(f"{cand.domain:<20} score={cand.score}/100 ({cand.pattern})")
```

### Async & Streaming API

```python
import asyncio
from tldscout import DomainScout, ScoutConfig

async def main() -> None:
    scout = DomainScout(
        config=ScoutConfig(
            max_concurrency=12,
            per_host_delay=0.35,
            irnic_delay=0.75,
            check_dns=True,
        )
    )

    # Stream reports as soon as each registry responds
    async for report in scout.iter_check(["parscloud.ir", "parscloud.com", "parscloud.ai"]):
        print(f"{report.domain:<18} -> {report.status.value.upper()} ({report.latency_ms:.0f}ms)")

asyncio.run(main())
```

---

## TLD Presets

| Preset | Included TLDs |
| :--- | :--- |
| `iran` | `.ir`, `.co.ir`, `.com` |
| `startup` | `.com`, `.ir`, `.io`, `.ai`, `.dev`, `.app`, `.co` |
| `global` | `.com`, `.net`, `.org`, `.io`, `.ai`, `.dev`, `.co` |
| `devs` | `.dev`, `.io`, `.ai`, `.app`, `.sh`, `.cloud`, `.tech`, `.run` |
| `aiml` | `.ai`, `.com`, `.io`, `.dev`, `.app`, `.ir` |
| `full` | `.com`, `.ir`, `.io`, `.ai`, `.dev`, `.app`, `.co`, `.net`, `.org`, `.me`, `.xyz`, `.tech` |

---

## Development & Testing

All unit tests run 100% deterministically offline via injectable protocol transports:

```bash
pip install -e . pytest build
pytest
python -m build
```

---

## License

MIT License © 2026 [Hamidreza Moghaddam Kohi](https://github.com/mrhamidrezam)

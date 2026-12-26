"""tldscout — Zero-dependency bulk domain availability checker, .ir (IRNIC) & global RDAP/WHOIS scout."""

from __future__ import annotations

__version__ = "0.1.0"

from tldscout.domain import DomainValidationError, ParsedDomain, expand_targets, parse_domain
from tldscout.formatters import (
    format_candidates_table,
    format_csv,
    format_dossier,
    format_json,
    format_markdown,
    format_table,
)
from tldscout.generator import generate_candidates, score_brandability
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
    RdapRawResponse,
    RdapTransport,
    WhoisTransport,
    parse_rdap_response,
    parse_whois_response,
)
from tldscout.registry import BUILTIN_REGISTRY, TLD_PRESETS, TldEndpoint, TldRegistry, resolve_tld_list
from tldscout.scout import DomainScout, check_domain, check_domains, suggest_and_check

__all__ = [
    "__version__",
    "BUILTIN_REGISTRY",
    "BrandCandidate",
    "BulkSummary",
    "CheckMethod",
    "DefaultDnsTransport",
    "DefaultRdapTransport",
    "DefaultWhoisTransport",
    "DnsSnapshot",
    "DnsTransport",
    "DomainReport",
    "DomainScout",
    "DomainStatus",
    "DomainValidationError",
    "ParsedDomain",
    "RdapRawResponse",
    "RdapTransport",
    "ScoutConfig",
    "TLD_PRESETS",
    "TldEndpoint",
    "TldRegistry",
    "WhoisMetadata",
    "WhoisTransport",
    "check_domain",
    "check_domains",
    "expand_targets",
    "format_candidates_table",
    "format_csv",
    "format_dossier",
    "format_json",
    "format_markdown",
    "format_table",
    "generate_candidates",
    "parse_domain",
    "parse_rdap_response",
    "parse_whois_response",
    "resolve_tld_list",
    "score_brandability",
    "suggest_and_check",
]

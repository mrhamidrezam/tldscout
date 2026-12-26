"""Domain normalization, IDN/Punycode handling, TLD extraction, and RFC 1035 validation."""

from __future__ import annotations

import re
from dataclasses import dataclass

_PERSIAN_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Common multi-part public suffixes with special emphasis on Iranian (.ir) and global ccTLDs.
MULTI_PART_TLDS: frozenset[str] = frozenset(
    {
        "co.ir",
        "ac.ir",
        "org.ir",
        "net.ir",
        "gov.ir",
        "id.ir",
        "sch.ir",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.tr",
        "org.tr",
        "com.br",
        "co.in",
        "co.nz",
        "co.za",
        "com.cn",
        "com.sg",
        "com.my",
        "com.mx",
        "com.ua",
        "com.pl",
        "co.kr",
    }
)

# IRNIC policy requires standard .ir registrations to have at least 3 characters (with rare legacy exceptions).
IR_TLDS: frozenset[str] = frozenset(
    {"ir", "co.ir", "ac.ir", "org.ir", "net.ir", "gov.ir", "id.ir", "sch.ir"}
)


class DomainValidationError(ValueError):
    """Raised when a domain name fails syntax or RFC 1035/IDNA validation."""


@dataclass(frozen=True, slots=True)
class ParsedDomain:
    """Normalized representation of a registrable domain."""

    domain: str
    ascii_domain: str
    sld: str
    tld: str
    root_tld: str
    is_idn: bool

    @property
    def is_ir(self) -> bool:
        return self.root_tld == "ir"


def normalize_input(raw: str) -> str:
    """Strip URL schemes, paths, ports, whitespace, leading www., and Persian/Arabic digits."""
    value = raw.strip().translate(_PERSIAN_DIGITS)
    if not value:
        raise DomainValidationError("Domain input cannot be empty.")

    # Strip scheme if a full URL was pasted
    value = _SCHEME_RE.sub("", value)
    # Strip path, query, fragment, userinfo
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in value:
        value = value.rsplit("@", 1)[-1]
    # Strip port if present
    if ":" in value:
        value = value.split(":", 1)[0]

    value = value.strip().strip(".").lower()
    if value.startswith("www.") and value.count(".") >= 2:
        value = value[4:]
    return value


def extract_tld(ascii_domain: str) -> tuple[str, str, str]:
    """Return ``(sld, tld, root_tld)`` for a validated ASCII domain."""
    parts = ascii_domain.split(".")
    if len(parts) < 2:
        raise DomainValidationError(f"Domain '{ascii_domain}' must include a TLD.")

    if len(parts) >= 3:
        candidate_two = f"{parts[-2]}.{parts[-1]}"
        if candidate_two in MULTI_PART_TLDS:
            return parts[-3], candidate_two, parts[-1]

    return parts[-2], parts[-1], parts[-1]


def parse_domain(raw: str) -> ParsedDomain:
    """Validate and parse a domain name (ASCII or IDN/Unicode) into a ``ParsedDomain``."""
    cleaned = normalize_input(raw)
    if not cleaned:
        raise DomainValidationError("Domain name is empty after normalization.")
    if ".." in cleaned:
        raise DomainValidationError(f"Domain '{raw}' contains consecutive dots.")
    if any(ch.isspace() for ch in cleaned):
        raise DomainValidationError(f"Domain '{raw}' contains whitespace.")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise DomainValidationError(f"Domain '{raw}' is missing a top-level domain.")

    ascii_labels: list[str] = []
    is_idn = False
    for label in labels:
        if not label:
            raise DomainValidationError(f"Domain '{raw}' contains an empty label.")
        try:
            encoded = label.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise DomainValidationError(f"Invalid IDN label '{label}' in '{raw}': {exc}") from exc
        if encoded != label:
            is_idn = True
        if not _ASCII_LABEL_RE.match(encoded):
            raise DomainValidationError(
                f"Invalid DNS label '{label}' (encoded: '{encoded}') in '{raw}'."
            )
        ascii_labels.append(encoded)

    ascii_domain = ".".join(ascii_labels)
    if len(ascii_domain) > 253:
        raise DomainValidationError(f"Domain '{raw}' exceeds maximum length of 253 characters.")

    root_tld = ascii_labels[-1]
    if root_tld.isdigit() or len(root_tld) < 2:
        raise DomainValidationError(f"Invalid top-level domain '.{root_tld}' in '{raw}'.")

    sld, tld, root = extract_tld(ascii_domain)
    # Keep only the registrable domain (drop subdomains if caller passed sub.example.com)
    registrable_ascii = f"{sld}.{tld}"
    if is_idn:
        # Preserve unicode representation for the registrable portion
        tld_label_count = tld.count(".") + 1
        registrable_unicode = ".".join(labels[-(tld_label_count + 1) :])
    else:
        registrable_unicode = registrable_ascii

    return ParsedDomain(
        domain=registrable_unicode,
        ascii_domain=registrable_ascii,
        sld=sld,
        tld=tld,
        root_tld=root,
        is_idn=is_idn,
    )


def expand_targets(
    inputs: list[str] | tuple[str, ...],
    tlds: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Expand bare labels using ``tlds`` while keeping full domains intact.

    Example:
        ``expand_targets(["parscloud", "nic.ir"], ["com", "ir"])``
        -> ``["parscloud.com", "parscloud.ir", "nic.ir"]``
    """
    normalized_tlds = [t.strip().lstrip(".").lower() for t in (tlds or ()) if t.strip()]
    seen: set[str] = set()
    results: list[str] = []

    for raw in inputs:
        item = raw.strip().translate(_PERSIAN_DIGITS)
        if not item:
            continue
        cleaned = normalize_input(item) if "://" in item or "/" in item else item.strip().strip(".").lower()
        if "." in cleaned:
            if cleaned not in seen:
                seen.add(cleaned)
                results.append(cleaned)
        elif normalized_tlds:
            for tld in normalized_tlds:
                candidate = f"{cleaned}.{tld}"
                if candidate not in seen:
                    seen.add(candidate)
                    results.append(candidate)
        else:
            if cleaned not in seen:
                seen.add(cleaned)
                results.append(cleaned)

    return results

"""Brandable domain name generator, permutation builder, and heuristic scorer."""

from __future__ import annotations

import re
from collections.abc import Sequence

from tldscout.domain import parse_domain
from tldscout.models import BrandCandidate
from tldscout.registry import resolve_tld_list

_CLEAN_RE = re.compile(r"[^a-z0-9]+")
_VOWELS = frozenset("aeiou")

STARTUP_PREFIXES: tuple[str, ...] = ("get", "try", "use", "go", "my", "hey", "open", "fast", "pro")
STARTUP_SUFFIXES: tuple[str, ...] = (
    "hq",
    "hub",
    "lab",
    "labs",
    "ly",
    "ify",
    "app",
    "kit",
    "box",
    "flow",
    "base",
    "stack",
    "grid",
    "pulse",
    "cloud",
    "ops",
)

IRAN_PREFIXES: tuple[str, ...] = ("pars", "iran", "ir", "novin", "pishro", "ham", "bama", "negah")
IRAN_SUFFIXES: tuple[str, ...] = (
    "yar",
    "ban",
    "saz",
    "gah",
    "kadeh",
    "chi",
    "kala",
    "bazar",
    "shahr",
    "pay",
    "net",
    "web",
    "iran",
)

TLD_WEIGHTS: dict[str, int] = {
    "com": 18,
    "ir": 16,
    "ai": 16,
    "io": 15,
    "dev": 14,
    "app": 13,
    "co": 12,
    "co.ir": 11,
    "net": 10,
    "org": 10,
    "sh": 9,
    "cloud": 9,
    "tech": 8,
}


def sanitize_seed(seed: str) -> str:
    """Normalize a raw keyword into a clean lowercase alphanumeric token."""
    return _CLEAN_RE.sub("", seed.strip().lower())


def drop_inner_vowels(word: str) -> str:
    """Create a punchy startup contraction by removing inner vowels (e.g., ``builder`` -> ``bldr``)."""
    if len(word) <= 4:
        return word
    first = word[0]
    last = word[-1]
    middle = "".join(ch for ch in word[1:-1] if ch not in _VOWELS)
    contracted = first + middle + last
    return contracted if len(contracted) >= 3 else word


def score_brandability(label: str, tld: str, pattern: str) -> int:
    """Compute a deterministic 0-100 brandability score for a domain candidate."""
    score = 50

    # Ideal length: 4-9 characters
    length = len(label)
    if 4 <= length <= 8:
        score += 20
    elif 9 <= length <= 12:
        score += 12
    elif length == 3:
        score += 14
    elif length <= 16:
        score += 4
    else:
        score -= 10

    # Cleanliness: hyphens and digits reduce verbal memorability
    if "-" in label:
        score -= 6
    if any(ch.isdigit() for ch in label):
        score -= 8

    # Pronounceability heuristic: balanced vowel ratio
    letters = [ch for ch in label if ch.isalpha()]
    if letters:
        vowel_ratio = sum(1 for ch in letters if ch in _VOWELS) / len(letters)
        if 0.25 <= vowel_ratio <= 0.55:
            score += 10
        elif vowel_ratio < 0.15 or vowel_ratio > 0.70:
            score -= 6

    # Pattern preference
    if pattern == "exact":
        score += 18
    elif pattern == "domain-hack":
        score += 16
    elif pattern == "compound":
        score += 16
    elif pattern == "hyphen":
        score += 14
    elif pattern == "contraction":
        score += 2

    # TLD prestige weight
    score += TLD_WEIGHTS.get(tld, 5) - 8

    return max(1, min(100, score))


def generate_candidates(
    seeds: Sequence[str],
    *,
    tlds: str | Sequence[str] = "startup",
    style: str = "hybrid",
    include_hyphens: bool = False,
    limit: int = 40,
) -> list[BrandCandidate]:
    """Generate ranked, RFC-valid, brandable domain candidates from one or more keywords.

    Args:
        seeds: One or more brand keywords (e.g., ``["pars", "pay"]``).
        tlds: TLD preset name (``"iran"``, ``"startup"``, ``"global"``, ``"tech"``) or TLD list.
        style: ``"startup"``, ``"iran"``, or ``"hybrid"``.
        include_hyphens: Include hyphenated compound permutations when multiple seeds are given.
        limit: Maximum number of candidates to return (sorted by score descending).
    """
    clean_seeds = [s for s in (sanitize_seed(item) for item in seeds) if s]
    if not clean_seeds:
        return []

    target_tlds = resolve_tld_list(tlds)
    if not target_tlds:
        return []

    style_norm = style.strip().lower()
    if style_norm == "iran":
        prefixes = IRAN_PREFIXES
        suffixes = IRAN_SUFFIXES
    elif style_norm == "startup":
        prefixes = STARTUP_PREFIXES
        suffixes = STARTUP_SUFFIXES
    else:
        prefixes = STARTUP_PREFIXES[:5] + IRAN_PREFIXES[:4]
        suffixes = STARTUP_SUFFIXES[:8] + IRAN_SUFFIXES[:6]

    # Collect (label, pattern) pairs
    raw_labels: list[tuple[str, str]] = []
    seen_labels: set[str] = set()

    def add_label(lbl: str, pattern: str) -> None:
        if not lbl or len(lbl) > 63 or lbl in seen_labels:
            return
        seen_labels.add(lbl)
        raw_labels.append((lbl, pattern))

    # 1. Exact seeds
    for seed in clean_seeds:
        add_label(seed, "exact")

    # 2. Multi-seed compounds
    if len(clean_seeds) >= 2:
        first, second = clean_seeds[0], clean_seeds[1]
        add_label(f"{first}{second}", "compound")
        add_label(f"{second}{first}", "compound")
        if include_hyphens:
            add_label(f"{first}-{second}", "hyphen")
            add_label(f"{second}-{first}", "hyphen")

    primary = clean_seeds[0]

    # 3. Vowel-dropped contraction
    contracted = drop_inner_vowels(primary)
    if contracted != primary:
        add_label(contracted, "contraction")

    # 4. Suffix & prefix permutations
    for suf in suffixes:
        if not primary.endswith(suf):
            add_label(f"{primary}{suf}", "suffix")
    for pre in prefixes:
        if not primary.startswith(pre):
            add_label(f"{pre}{primary}", "prefix")

    candidates: list[BrandCandidate] = []
    seen_domains: set[str] = set()

    # 5. Domain hacks (e.g., "parsio" -> "pars.io", "payir" -> "pay.ir")
    for seed in clean_seeds:
        for tld in target_tlds:
            if "." not in tld and len(seed) > len(tld) + 2 and seed.endswith(tld):
                hack_label = seed[: -len(tld)]
                domain_str = f"{hack_label}.{tld}"
                if domain_str not in seen_domains:
                    try:
                        parsed = parse_domain(domain_str)
                    except ValueError:
                        continue
                    seen_domains.add(parsed.ascii_domain)
                    candidates.append(
                        BrandCandidate(
                            domain=parsed.domain,
                            label=parsed.sld,
                            tld=parsed.tld,
                            pattern="domain-hack",
                            score=score_brandability(parsed.sld, parsed.tld, "domain-hack"),
                        )
                    )

    # 6. Expand labels across target TLDs
    for lbl, pattern in raw_labels:
        for tld in target_tlds:
            # IRNIC requires >= 3 chars for .ir labels
            if tld.endswith("ir") and len(lbl) < 3:
                continue
            domain_str = f"{lbl}.{tld}"
            if domain_str in seen_domains:
                continue
            try:
                parsed = parse_domain(domain_str)
            except ValueError:
                continue
            seen_domains.add(parsed.ascii_domain)
            candidates.append(
                BrandCandidate(
                    domain=parsed.domain,
                    label=parsed.sld,
                    tld=parsed.tld,
                    pattern=pattern,
                    score=score_brandability(parsed.sld, parsed.tld, pattern),
                )
            )

    candidates.sort(key=lambda c: (-c.score, len(c.label), c.domain))
    return candidates[: max(0, limit)]

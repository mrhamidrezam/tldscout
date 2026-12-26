"""Authoritative TLD endpoint registry (RDAP + WHOIS) and IANA RDAP bootstrap support."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


@dataclass(frozen=True, slots=True)
class TldEndpoint:
    """Protocol endpoints for a specific TLD or multi-part suffix."""

    tld: str
    rdap_url: str | None = None
    whois_host: str | None = None
    whois_port: int = 43
    dialect: str = "generic"  # "irnic", "verisign", "denic", "nominet", "generic"


# Curated built-in registry so zero network bootstrap is needed for 55+ common TLDs.
BUILTIN_REGISTRY: dict[str, TldEndpoint] = {
    # Iranian ccTLD & official IRNIC second-level zones
    "ir": TldEndpoint("ir", None, "whois.nic.ir", 43, "irnic"),
    "co.ir": TldEndpoint("co.ir", None, "whois.nic.ir", 43, "irnic"),
    "ac.ir": TldEndpoint("ac.ir", None, "whois.nic.ir", 43, "irnic"),
    "org.ir": TldEndpoint("org.ir", None, "whois.nic.ir", 43, "irnic"),
    "net.ir": TldEndpoint("net.ir", None, "whois.nic.ir", 43, "irnic"),
    "gov.ir": TldEndpoint("gov.ir", None, "whois.nic.ir", 43, "irnic"),
    "id.ir": TldEndpoint("id.ir", None, "whois.nic.ir", 43, "irnic"),
    "sch.ir": TldEndpoint("sch.ir", None, "whois.nic.ir", 43, "irnic"),
    # Major legacy gTLDs
    "com": TldEndpoint("com", "https://rdap.verisign.com/com/v1/", "whois.verisign-grs.com", 43, "verisign"),
    "net": TldEndpoint("net", "https://rdap.verisign.com/net/v1/", "whois.verisign-grs.com", 43, "verisign"),
    "org": TldEndpoint("org", "https://rdap.publicinterestregistry.org/rdap/", "whois.pir.org", 43, "generic"),
    "info": TldEndpoint("info", "https://rdap.identitydigital.services/rdap/", "whois.nic.info", 43, "generic"),
    "biz": TldEndpoint("biz", "https://rdap.nic.biz/", "whois.nic.biz", 43, "generic"),
    # Popular tech, AI & startup TLDs
    "io": TldEndpoint("io", "https://rdap.identitydigital.services/rdap/", "whois.nic.io", 43, "generic"),
    "ai": TldEndpoint("ai", "https://rdap.identitydigital.services/rdap/", "whois.nic.ai", 43, "generic"),
    "dev": TldEndpoint("dev", "https://pubapi.registry.google/rdap/", "whois.nic.google", 43, "generic"),
    "app": TldEndpoint("app", "https://pubapi.registry.google/rdap/", "whois.nic.google", 43, "generic"),
    "page": TldEndpoint("page", "https://pubapi.registry.google/rdap/", "whois.nic.google", 43, "generic"),
    "new": TldEndpoint("new", "https://pubapi.registry.google/rdap/", "whois.nic.google", 43, "generic"),
    "co": TldEndpoint("co", "https://rdap.registry.co/rdap/", "whois.registry.co", 43, "generic"),
    "me": TldEndpoint("me", "https://rdap.identitydigital.services/rdap/", "whois.nic.me", 43, "generic"),
    "xyz": TldEndpoint("xyz", "https://rdap.centralnic.com/xyz/", "whois.nic.xyz", 43, "generic"),
    "tech": TldEndpoint("tech", "https://rdap.centralnic.com/tech/", "whois.nic.tech", 43, "generic"),
    "cloud": TldEndpoint("cloud", "https://rdap.registry.cloud/rdap/", "whois.nic.cloud", 43, "generic"),
    "sh": TldEndpoint("sh", "https://rdap.identitydigital.services/rdap/", "whois.nic.sh", 43, "generic"),
    "gg": TldEndpoint("gg", None, "whois.gg", 43, "generic"),
    "so": TldEndpoint("so", "https://rdap.nic.so/", "whois.nic.so", 43, "generic"),
    "to": TldEndpoint("to", None, "whois.tonic.to", 43, "generic"),
    "run": TldEndpoint("run", "https://rdap.identitydigital.services/rdap/", "whois.nic.run", 43, "generic"),
    "tools": TldEndpoint("tools", "https://rdap.identitydigital.services/rdap/", "whois.nic.tools", 43, "generic"),
    "codes": TldEndpoint("codes", "https://rdap.identitydigital.services/rdap/", "whois.nic.codes", 43, "generic"),
    "systems": TldEndpoint("systems", "https://rdap.identitydigital.services/rdap/", "whois.nic.systems", 43, "generic"),
    "software": TldEndpoint("software", "https://rdap.identitydigital.services/rdap/", "whois.nic.software", 43, "generic"),
    "digital": TldEndpoint("digital", "https://rdap.identitydigital.services/rdap/", "whois.nic.digital", 43, "generic"),
    "agency": TldEndpoint("agency", "https://rdap.identitydigital.services/rdap/", "whois.nic.agency", 43, "generic"),
    "studio": TldEndpoint("studio", "https://rdap.identitydigital.services/rdap/", "whois.nic.studio", 43, "generic"),
    "design": TldEndpoint("design", "https://rdap.nic.design/", "whois.nic.design", 43, "generic"),
    "store": TldEndpoint("store", "https://rdap.centralnic.com/store/", "whois.nic.store", 43, "generic"),
    "shop": TldEndpoint("shop", "https://rdap.gmoregistry.net/rdap/", "whois.nic.shop", 43, "generic"),
    "online": TldEndpoint("online", "https://rdap.centralnic.com/online/", "whois.nic.online", 43, "generic"),
    "site": TldEndpoint("site", "https://rdap.centralnic.com/site/", "whois.nic.site", 43, "generic"),
    "cc": TldEndpoint("cc", "https://tld-rdap.verisign.com/cc/v1/", "ccwhois.verisign-grs.com", 43, "verisign"),
    "tv": TldEndpoint("tv", "https://rdap.nic.tv/", "whois.nic.tv", 43, "generic"),
    "fm": TldEndpoint("fm", "https://rdap.centralnic.com/fm/", "whois.nic.fm", 43, "generic"),
    "ly": TldEndpoint("ly", None, "whois.nic.ly", 43, "generic"),
    "vc": TldEndpoint("vc", "https://rdap.identitydigital.services/rdap/", "whois.nic.vc", 43, "generic"),
    "pro": TldEndpoint("pro", "https://rdap.identitydigital.services/rdap/", "whois.nic.pro", 43, "generic"),
    # Major regional ccTLDs
    "uk": TldEndpoint("uk", "https://rdap.nominet.uk/uk/", "whois.nic.uk", 43, "nominet"),
    "co.uk": TldEndpoint("co.uk", "https://rdap.nominet.uk/uk/", "whois.nic.uk", 43, "nominet"),
    "org.uk": TldEndpoint("org.uk", "https://rdap.nominet.uk/uk/", "whois.nic.uk", 43, "nominet"),
    "de": TldEndpoint("de", None, "whois.denic.de", 43, "denic"),
    "fr": TldEndpoint("fr", "https://rdap.nic.fr/", "whois.nic.fr", 43, "generic"),
    "nl": TldEndpoint("nl", "https://rdap.sidn.nl/", "whois.domain-registry.nl", 43, "generic"),
    "ca": TldEndpoint("ca", "https://rdap.ca.fury.ca/rdap/", "whois.cira.ca", 43, "generic"),
    "au": TldEndpoint("au", "https://rdap.cctld.au/rdap/", "whois.auda.org.au", 43, "generic"),
    "com.au": TldEndpoint("com.au", "https://rdap.cctld.au/rdap/", "whois.auda.org.au", 43, "generic"),
    "us": TldEndpoint("us", "https://rdap.nic.us/", "whois.nic.us", 43, "generic"),
    "eu": TldEndpoint("eu", None, "whois.eu", 43, "generic"),
    "ch": TldEndpoint("ch", "https://rdap.nic.ch/", "whois.nic.ch", 43, "generic"),
    "se": TldEndpoint("se", None, "whois.iis.se", 43, "generic"),
    "jp": TldEndpoint("jp", None, "whois.jprs.jp", 43, "generic"),
    "in": TldEndpoint("in", "https://rdap.nixiregistry.in/rdap/", "whois.nixiregistry.in", 43, "generic"),
    "tr": TldEndpoint("tr", None, "whois.trabis.gov.tr", 43, "generic"),
}

TLD_PRESETS: dict[str, tuple[str, ...]] = {
    "iran": ("ir", "co.ir", "com"),
    "startup": ("com", "ir", "io", "ai", "dev", "app", "co"),
    "global": ("com", "net", "org", "io", "ai", "dev", "co"),
    "devs": ("dev", "io", "ai", "app", "sh", "cloud", "tech", "run"),
    "aiml": ("ai", "com", "io", "dev", "app", "ir"),
    "full": ("com", "ir", "io", "ai", "dev", "app", "co", "net", "org", "me", "xyz", "tech"),
}


def resolve_tld_list(spec: str | list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Resolve a TLD preset name or comma-separated/sequence TLD list into a deduplicated tuple."""
    if isinstance(spec, str):
        raw = spec.strip().lower()
        if raw and "," not in raw and not raw.startswith(".") and raw in TLD_PRESETS:
            return TLD_PRESETS[raw]
        tokens = [tok.strip().lower().lstrip(".") for tok in raw.split(",") if tok.strip()]
    else:
        tokens = [str(tok).strip().lower().lstrip(".") for tok in spec if str(tok).strip()]

    resolved: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        if token not in seen:
            seen.add(token)
            resolved.append(token)
    return tuple(resolved)


class TldRegistry:
    """Resolves TLDs to RDAP and WHOIS endpoints with optional IANA RDAP bootstrap."""

    def __init__(
        self,
        *,
        custom_endpoints: dict[str, TldEndpoint] | None = None,
        bootstrap_ttl_seconds: float = 3600.0,
    ) -> None:
        self._endpoints: dict[str, TldEndpoint] = dict(BUILTIN_REGISTRY)
        if custom_endpoints:
            for key, value in custom_endpoints.items():
                self._endpoints[key.lower().lstrip(".")] = value
        self._bootstrap_map: dict[str, str] = {}
        self._bootstrap_loaded_at: float = 0.0
        self._bootstrap_ttl = bootstrap_ttl_seconds

    def lookup(self, tld: str, root_tld: str | None = None) -> TldEndpoint:
        """Find the best endpoint for ``tld`` (falling back to ``root_tld`` or IANA bootstrap)."""
        key = tld.lower().lstrip(".")
        if key in self._endpoints:
            return self._endpoints[key]

        root = (root_tld or key.rsplit(".", 1)[-1]).lower().lstrip(".")
        if root in self._endpoints:
            base = self._endpoints[root]
            return TldEndpoint(
                tld=key,
                rdap_url=base.rdap_url,
                whois_host=base.whois_host,
                whois_port=base.whois_port,
                dialect=base.dialect,
            )

        if root in self._bootstrap_map:
            return TldEndpoint(
                tld=key,
                rdap_url=self._bootstrap_map[root],
                whois_host=f"whois.nic.{root}",
                whois_port=43,
                dialect="generic",
            )

        return TldEndpoint(
            tld=key,
            rdap_url=None,
            whois_host=f"whois.nic.{root}",
            whois_port=43,
            dialect="generic",
        )

    def load_iana_bootstrap(self, *, timeout: float = 8.0, force: bool = False) -> int:
        """Fetch IANA's official RDAP DNS bootstrap JSON and populate the lookup cache."""
        now = time.monotonic()
        if not force and self._bootstrap_map and (now - self._bootstrap_loaded_at) < self._bootstrap_ttl:
            return len(self._bootstrap_map)

        req = urllib.request.Request(
            IANA_RDAP_BOOTSTRAP_URL,
            headers={"Accept": "application/json", "User-Agent": "tldscout/0.1.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))

        return self.load_bootstrap_payload(payload)

    def load_bootstrap_payload(self, payload: dict[str, object]) -> int:
        """Load an IANA RDAP bootstrap JSON dictionary directly (also useful for offline tests)."""
        services = payload.get("services")
        if not isinstance(services, list):
            return 0

        loaded = 0
        for entry in services:
            if not isinstance(entry, list) or len(entry) != 2:
                continue
            tlds, urls = entry
            if not isinstance(tlds, list) or not isinstance(urls, list) or not urls:
                continue
            base_url = str(urls[0]).rstrip("/") + "/"
            for tld in tlds:
                key = str(tld).strip().lower().lstrip(".")
                if key:
                    self._bootstrap_map[key] = base_url
                    loaded += 1

        self._bootstrap_loaded_at = time.monotonic()
        return loaded

    def list_endpoints(self) -> list[TldEndpoint]:
        """Return all built-in and custom endpoints sorted by TLD."""
        return sorted(self._endpoints.values(), key=lambda e: e.tld)

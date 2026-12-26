"""Tests for TLD registry, IANA bootstrap loader, and brandable domain generator."""

from __future__ import annotations

from tldscout.generator import drop_inner_vowels, generate_candidates, score_brandability
from tldscout.registry import TldRegistry, resolve_tld_list


def test_registry_builtin_endpoints_and_presets() -> None:
    reg = TldRegistry()
    ir_ep = reg.lookup("ir")
    assert ir_ep.whois_host == "whois.nic.ir"
    assert ir_ep.dialect == "irnic"
    assert ir_ep.rdap_url is None

    co_ir_ep = reg.lookup("co.ir", "ir")
    assert co_ir_ep.whois_host == "whois.nic.ir"
    assert co_ir_ep.dialect == "irnic"

    com_ep = reg.lookup("com")
    assert com_ep.rdap_url == "https://rdap.verisign.com/com/v1/"
    assert com_ep.whois_host == "whois.verisign-grs.com"

    assert resolve_tld_list("iran") == ("ir", "co.ir", "com")
    assert resolve_tld_list("com, .ir, ai, com") == ("com", "ir", "ai")


def test_registry_iana_bootstrap_payload_loading() -> None:
    reg = TldRegistry()
    count = reg.load_bootstrap_payload(
        {
            "version": "1.0",
            "services": [
                [["coffee", "pizza"], ["https://rdap.donuts.co/rdap"]],
                [["customtld"], ["https://rdap.example.test/v1/"]],
            ],
        }
    )
    assert count == 3
    ep = reg.lookup("coffee")
    assert ep.rdap_url == "https://rdap.donuts.co/rdap/"
    assert ep.whois_host == "whois.nic.coffee"


def test_generator_startup_iran_and_domain_hacks() -> None:
    assert drop_inner_vowels("builder") == "bldr"
    assert drop_inner_vowels("pay") == "pay"

    # Domain hack detection ("payir" -> "pay.ir", "parsio" -> "pars.io")
    cands = generate_candidates(["payir", "parsio"], tlds="ir,io,com", style="startup", limit=30)
    domains = {c.domain for c in cands}
    assert "pay.ir" in domains
    assert "pars.io" in domains
    # Scores are sorted descending
    scores = [c.score for c in cands]
    assert scores == sorted(scores, reverse=True)

    # Iranian style includes Persian-friendly suffixes/prefixes and respects >=3 char .ir rule
    ir_cands = generate_candidates(["ab"], tlds="ir,com", style="iran", limit=25)
    assert all(not (c.tld == "ir" and len(c.label) < 3) for c in ir_cands)
    assert any(c.label.startswith("pars") or c.label.endswith("yar") or c.label.endswith("saz") for c in ir_cands)

    # Multi-seed compounds + optional hyphens
    multi = generate_candidates(["pars", "cloud"], tlds="com,ir", include_hyphens=True, limit=40)
    multi_domains = {c.domain for c in multi}
    assert "parscloud.com" in multi_domains
    assert "parscloud.ir" in multi_domains
    assert "pars-cloud.com" in multi_domains

    assert score_brandability("nova", "com", "exact") > score_brandability("super-long-name-99", "xyz", "hyphen")

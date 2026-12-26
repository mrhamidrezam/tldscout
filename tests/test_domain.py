"""Tests for domain normalization, IDN/Punycode handling, TLD extraction, and validation."""

from __future__ import annotations

import pytest

from tldscout.domain import DomainValidationError, expand_targets, normalize_input, parse_domain


def test_normalize_strips_urls_www_ports_and_persian_digits() -> None:
    assert normalize_input("  HTTPS://WWW.Digikala.IR:443/product/۱۲۳?ref=1#top  ") == "digikala.ir"
    assert normalize_input("https://shop۲۴.co.ir/path") == "shop24.co.ir"
    assert normalize_input("Example.COM.") == "example.com"


def test_parse_standard_and_iranian_multipart_tlds() -> None:
    d_ir = parse_domain("nic.ir")
    assert d_ir.domain == "nic.ir"
    assert d_ir.ascii_domain == "nic.ir"
    assert d_ir.sld == "nic"
    assert d_ir.tld == "ir"
    assert d_ir.root_tld == "ir"
    assert d_ir.is_ir is True
    assert d_ir.is_idn is False

    d_co_ir = parse_domain("api.sub.parscloud.co.ir")
    assert d_co_ir.domain == "parscloud.co.ir"
    assert d_co_ir.sld == "parscloud"
    assert d_co_ir.tld == "co.ir"
    assert d_co_ir.root_tld == "ir"
    assert d_co_ir.is_ir is True

    d_uk = parse_domain("portal.example.co.uk")
    assert d_uk.domain == "example.co.uk"
    assert d_uk.tld == "co.uk"
    assert d_uk.root_tld == "uk"
    assert d_uk.is_ir is False


def test_parse_idn_persian_domain() -> None:
    parsed = parse_domain("ایران.ir")
    assert parsed.is_idn is True
    assert parsed.domain == "ایران.ir"
    assert parsed.ascii_domain == "xn--mgba3a4f16a.ir"
    assert parsed.tld == "ir"
    assert parsed.is_ir is True


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "localhost",
        "-badstart.com",
        "badend-.ir",
        "two..dots.com",
        "has space.com",
        "123.456",
        "a" * 64 + ".com",
    ],
)
def test_parse_domain_rejects_invalid_inputs(bad_input: str) -> None:
    with pytest.raises(DomainValidationError):
        parse_domain(bad_input)


def test_expand_targets_mixes_bare_names_and_full_domains() -> None:
    targets = expand_targets(["parscloud", "nic.ir", "parscloud", "https://Example.COM/foo"], ["com", "ir"])
    assert targets == ["parscloud.com", "parscloud.ir", "nic.ir", "example.com"]

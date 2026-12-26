"""Tests for RDAP (RFC 9083), WHOIS (IRNIC .ir & generic), and date parsers."""

from __future__ import annotations

import json

from tldscout.models import DomainStatus
from tldscout.protocols import (
    RdapRawResponse,
    format_whois_query,
    parse_datetime_flexible,
    parse_rdap_response,
    parse_whois_response,
)

SAMPLE_IRNIC_REGISTERED = """\
% This is the IRNIC Whois server v2.0.0.
% Information related to 'parscloud.ir'

domain:         parscloud.ir
ascii:          parscloud.ir
remarks:        (Domain Holder) Pars Cloud Technologies Co.
holder-c:       pc123-irnic
admin-c:        pc123-irnic
nserver:        ns1.parscloud.ir
nserver:        ns2.parscloud.ir
last-updated:   2026-06-15
expire-date:    2028-06-15
source:         IRNIC

nic-hdl:        pc123-irnic
org:            Pars Cloud Technologies Co.
"""

SAMPLE_IRNIC_AVAILABLE = """\
% This is the IRNIC Whois server v2.0.0.
% Information related to 'available-xyz-9988.ir'

%ERROR:101: no entries found
%
% No entries found in the selected source(s).
"""

SAMPLE_IRNIC_RATE_LIMIT = """\
%ERROR:201: access control limit reached for 203.0.113.10
"""

SAMPLE_RDAP_REGISTERED = json.dumps(
    {
        "objectClassName": "domain",
        "ldhName": "EXAMPLE.COM",
        "status": ["client delete prohibited", "client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2028-08-13T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-08-14T08:01:43Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "handle": "376",
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]],
            }
        ],
        "nameservers": [
            {"ldhName": "A.IANA-SERVERS.NET"},
            {"ldhName": "B.IANA-SERVERS.NET"},
        ],
        "secureDNS": {"delegationSigned": True},
    }
)


def test_parse_irnic_registered_record() -> None:
    status, meta, err = parse_whois_response(SAMPLE_IRNIC_REGISTERED, dialect="irnic")
    assert status is DomainStatus.REGISTERED
    assert err is None
    assert meta is not None
    assert meta.registrar == "IRNIC (nic.ir)"
    assert meta.holder == "Pars Cloud Technologies Co."
    assert meta.nameservers == ("ns1.parscloud.ir", "ns2.parscloud.ir")
    assert meta.expires_at is not None and meta.expires_at.year == 2028
    assert meta.updated_at is not None and meta.updated_at.year == 2026
    assert meta.raw_source == "IRNIC"


def test_parse_irnic_available_and_rate_limited() -> None:
    status, meta, err = parse_whois_response(SAMPLE_IRNIC_AVAILABLE, dialect="irnic")
    assert status is DomainStatus.AVAILABLE
    assert meta is None
    assert err is None

    rl_status, _, rl_err = parse_whois_response(SAMPLE_IRNIC_RATE_LIMIT, dialect="irnic")
    assert rl_status is DomainStatus.RATE_LIMITED
    assert rl_err is not None


def test_parse_rdap_statuses() -> None:
    # 200 registered
    status, meta, err = parse_rdap_response(RdapRawResponse(200, SAMPLE_RDAP_REGISTERED))
    assert status is DomainStatus.REGISTERED
    assert err is None
    assert meta is not None
    assert meta.registrar == "RESERVED-Internet Assigned Numbers Authority"
    assert meta.nameservers == ("a.iana-servers.net", "b.iana-servers.net")
    assert meta.dnssec_signed is True
    assert meta.created_at is not None and meta.created_at.year == 1995
    assert meta.expires_at is not None and meta.expires_at.year == 2028

    # 404 available
    st404, meta404, err404 = parse_rdap_response(RdapRawResponse(404, '{"errorCode": 404}'))
    assert st404 is DomainStatus.AVAILABLE
    assert meta404 is None
    assert err404 is None

    # 429 rate limited
    st429, _, err429 = parse_rdap_response(RdapRawResponse(429, "", retry_after=3.0))
    assert st429 is DomainStatus.RATE_LIMITED
    assert err429 is not None

    # 400 invalid
    st400, _, _ = parse_rdap_response(RdapRawResponse(400, "bad domain"))
    assert st400 is DomainStatus.INVALID

    # malformed JSON
    st_bad, _, err_bad = parse_rdap_response(RdapRawResponse(200, "not-json"))
    assert st_bad is DomainStatus.ERROR
    assert err_bad is not None


def test_parse_generic_whois_registered_and_available() -> None:
    verisign_registered = """\
   Domain Name: EXAMPLE.COM
   Registrar: Example Registrar, Inc.
   Creation Date: 2020-01-15T10:00:00Z
   Registry Expiry Date: 2029-01-15T10:00:00Z
   Name Server: NS1.EXAMPLE.COM
   Name Server: NS2.EXAMPLE.COM
   DNSSEC: unsigned
"""
    status, meta, err = parse_whois_response(verisign_registered, dialect="verisign")
    assert status is DomainStatus.REGISTERED
    assert err is None
    assert meta is not None
    assert meta.registrar == "Example Registrar, Inc."
    assert meta.nameservers == ("ns1.example.com", "ns2.example.com")
    assert meta.dnssec_signed is False

    status_avail, _, _ = parse_whois_response("No match for domain \"FREEBRAND99.COM\".", dialect="verisign")
    assert status_avail is DomainStatus.AVAILABLE

    status_res, _, _ = parse_whois_response("Domain is reserved by registry.", dialect="generic")
    assert status_res is DomainStatus.RESERVED


def test_format_whois_query_dialects() -> None:
    assert format_whois_query("example.de", "denic") == "-T dn,ace example.de"
    assert format_whois_query("example.com", "verisign") == "domain example.com"
    assert format_whois_query("nic.ir", "irnic") == "nic.ir"


def test_parse_datetime_flexible() -> None:
    dt1 = parse_datetime_flexible("2028-06-15")
    assert dt1 is not None and dt1.year == 2028 and dt1.month == 6 and dt1.day == 15
    dt2 = parse_datetime_flexible("14-Aug-2027")
    assert dt2 is not None and dt2.year == 2027 and dt2.month == 8
    assert parse_datetime_flexible("not-a-date") is None

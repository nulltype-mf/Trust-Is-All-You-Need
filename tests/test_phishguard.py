from pathlib import Path

import pytest

from spyhack.common.domains import check_impersonation, decode_idn, registrable, skeleton
from spyhack.phishguard import analyze_email

SAMPLES = Path(__file__).parent.parent / "samples" / "emails"


@pytest.mark.parametrize("host,technique,brand", [
    ("paypa1.com", "homoglyph", "PayPal"),
    ("rnicrosoft.com", "homoglyph", "Microsoft"),
    ("xn--pple-43d.com", "IDN homoglyph", "Apple"),
    ("amazom.co.uk", "typosquat", "Amazon UK"),
    ("paypal.com.account-verify.top", "brand-in-subdomain", "PayPal"),
    ("hmrc-refund.com", "combosquat", "HMRC"),
    ("natwest-secure.co.uk", "combosquat", "NatWest"),
    ("bbc-news.co", "combosquat", "BBC"),
])
def test_impersonation_detected(host, technique, brand):
    imp = check_impersonation(host)
    assert imp is not None and imp.technique == technique and imp.brand == brand


@pytest.mark.parametrize("host", [
    "paypal.com", "login.paypal.com", "www.gov.uk", "notifications.service.gov.uk", "foo.hmrc.gov.uk",
    "github.com", "example.com", "pineapple.com", "officedepot.com", "olivetree.com", "bbc.co.uk",
])
def test_legitimate_or_unrelated_not_flagged(host):
    assert check_impersonation(host) is None


def test_domain_helpers():
    assert registrable("a.b.evil.co.uk") == "evil.co.uk"
    assert registrable("login.paypal.com") == "paypal.com"
    assert decode_idn("xn--pple-43d.com") == "аpple.com"
    assert skeleton("rnicr0soft") == skeleton("microsoft")


@pytest.mark.parametrize("name,expected_checks", [
    ("01_paypal_lookalike.eml", {"sender-lookalike", "link-lookalike", "link-mismatch", "dmarc", "reply-to"}),
    ("02_hmrc_refund_attachment.eml", {"sender-lookalike", "double-extension", "ip-link", "shortener"}),
    ("03_ceo_gift_cards.eml", {"display-name-address", "lang-payment", "lang-secrecy"}),
    ("05_microsoft_idn.eml", {"sender-lookalike", "embedded-form", "punycode-link"}),
])
def test_phishing_samples(name, expected_checks):
    report = analyze_email((SAMPLES / name).read_bytes())
    checks = {f.check for f in report.findings}
    assert expected_checks <= checks, checks
    assert report.verdict() == "LIKELY PHISHING"


def test_legitimate_sample_is_clean():
    report = analyze_email((SAMPLES / "04_legit_gov_uk.eml").read_bytes())
    assert report.score == 0, [f.title for f in report.findings]
    assert report.verdict() == "LIKELY SAFE"


def test_userinfo_trick_and_rtlo():
    raw = (
        "From: IT <it@example.com>\nSubject: hi\nAuthentication-Results: x; dmarc=pass\n"
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n"
        "--B\nContent-Type: text/plain\n\nSee https://www.microsoft.com@203.0.113.9/login\n"
        "--B\nContent-Type: application/octet-stream\nContent-Disposition: attachment; "
        "filename=\"invoice‮fdp.exe\"\n\nAAAA\n--B--\n"
    )
    checks = {f.check for f in analyze_email(raw).findings}
    assert {"userinfo-link", "ip-link", "risky-attachment", "rtlo"} <= checks


def test_garbage_input_does_not_crash():
    report = analyze_email(b"\x00\xff not an email at all")
    assert 0 <= report.score <= 100

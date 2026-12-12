"""Lookalike / impersonation domain detection.

Attackers rarely use the real domain of the brand they impersonate. They use
something that *looks* like it:

* homoglyphs / confusables      ``paypa1.com``, ``rnicrosoft.com``, ``аpple.com`` (Cyrillic а)
* typosquats                    ``amazom.co.uk``, ``gooogle.com``
* brand-in-subdomain            ``paypal.com.account-verify.top``
* combosquats                   ``hmrc-refund.com``, ``natwest-secure.co.uk``

This module normalises a domain to a "visual skeleton" and compares it with a
list of protected brands. It is pure standard library so it runs offline.
"""

from __future__ import annotations

import codecs
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

# Brands commonly impersonated in UK phishing campaigns (plus news outlets
# used by TruthLens). Registrable domain -> display name.
PROTECTED = {
    "paypal.com": "PayPal",
    "microsoft.com": "Microsoft",
    "office.com": "Microsoft Office",
    "outlook.com": "Outlook",
    "live.com": "Microsoft Live",
    "google.com": "Google",
    "apple.com": "Apple",
    "icloud.com": "iCloud",
    "amazon.co.uk": "Amazon UK",
    "amazon.com": "Amazon",
    "netflix.com": "Netflix",
    "linkedin.com": "LinkedIn",
    "facebook.com": "Facebook",
    "instagram.com": "Instagram",
    "dhl.com": "DHL",
    "royalmail.com": "Royal Mail",
    "evri.com": "Evri",
    "gov.uk": "GOV.UK",
    "hmrc.gov.uk": "HMRC",
    "dvla.gov.uk": "DVLA",
    "nhs.uk": "NHS",
    "ncsc.gov.uk": "NCSC",
    "barclays.co.uk": "Barclays",
    "natwest.com": "NatWest",
    "lloydsbank.com": "Lloyds Bank",
    "hsbc.co.uk": "HSBC",
    "santander.co.uk": "Santander",
    "monzo.com": "Monzo",
    "docusign.com": "DocuSign",
    "dropbox.com": "Dropbox",
    "bbc.co.uk": "BBC",
    "bbc.com": "BBC",
    "reuters.com": "Reuters",
    "theguardian.com": "The Guardian",
    "apnews.com": "Associated Press",
    "ft.com": "Financial Times",
    "who.int": "World Health Organization",
    "manchester.ac.uk": "University of Manchester",
}

# Multi-part public suffixes we care about (a full PSL is overkill offline).
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "nhs.uk", "police.uk",
    "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "co.in", "co.za", "com.cn",
}

# Characters/sequences that look alike. Applied after NFKD + lowercase.
CONFUSABLES = {
    # Cyrillic / Greek letters that render like Latin ones
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ο": "o", "α": "a", "ν": "v", "τ": "t",
    "κ": "k", "ρ": "p", "ι": "i", "ε": "e", "ԛ": "q", "ԝ": "w", "ɩ": "l",
    # digits and ASCII tricks
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "!": "i", "|": "l", "$": "s", "@": "a",
}
MULTI_CONFUSABLES = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m"), ("ii", "u")]

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "support",
    "rest", "fit", "loan", "men", "kim", "cam", "icu", "buzz", "monster", "sbs", "cfd", "lol",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy",
    "shorturl.at", "tiny.cc", "rebrand.ly", "s.id", "t.ly",
}


@lru_cache(maxsize=8192)  # pure function; brand-side values repeat on every call
def decode_idn(host: str) -> str:
    """Turn ``xn--pypal-4ve.com`` into its Unicode form so homoglyphs are visible."""
    out = []
    for label in host.lower().strip(".").split("."):
        if label.startswith("xn--"):
            try:
                label = codecs.decode(label[4:].encode("ascii"), "punycode")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def registrable(host: str) -> str:
    """Approximate eTLD+1: ``login.paypal.com.evil.co.uk`` -> ``evil.co.uk``."""
    parts = decode_idn(host).split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@lru_cache(maxsize=8192)  # pure function; brand-side values repeat on every call
def label_of(domain: str) -> str:
    """Brand-bearing label of a registrable domain: ``amazon.co.uk`` -> ``amazon``."""
    return registrable(domain).split(".")[0]


@lru_cache(maxsize=8192)  # pure function; brand-side values repeat on every call
def skeleton(text: str) -> str:
    """Visual skeleton: two strings with the same skeleton look the same to a human."""
    s = unicodedata.normalize("NFKD", text.lower())
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = "".join(CONFUSABLES.get(ch, ch) for ch in s)
    for a, b in MULTI_CONFUSABLES:
        s = s.replace(a, b)
    return s.replace("-", "").replace("_", "")


@lru_cache(maxsize=8192)  # pure function; brand-side values repeat on every call
def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_legit_for(host: str, brand_domain: str) -> bool:
    host = decode_idn(host)
    return host == brand_domain or host.endswith("." + brand_domain)


@dataclass
class Impersonation:
    host: str
    brand: str
    brand_domain: str
    technique: str
    detail: str


def check_impersonation(host: str, protected: dict[str, str] | None = None) -> Impersonation | None:
    """Return how ``host`` impersonates a protected brand, or ``None`` if it doesn't."""
    protected = protected or PROTECTED
    host = (host or "").lower().strip().strip(".")
    if not host or "." not in host:
        return None
    uhost = decode_idn(host)
    reg = registrable(uhost)
    reg_label = reg.split(".")[0]

    # If it *is* a protected domain (or subdomain of one) it's legitimate.
    for bd in protected:
        if is_legit_for(uhost, bd):
            return None

    non_ascii = any(ord(ch) > 127 for ch in uhost)
    for bd, brand in protected.items():
        b_label = label_of(bd)
        if len(b_label) < 3:
            continue
        # 1. homoglyph: looks identical once confusables are folded
        if skeleton(reg_label) == skeleton(b_label):
            tech = "IDN homoglyph" if non_ascii else "homoglyph"
            return Impersonation(host, brand, bd, tech, f"'{uhost}' renders like '{bd}'")
        # 2. typosquat: one or two keystrokes away
        dist = levenshtein(reg_label, b_label)
        if len(b_label) >= 6 and 0 < dist <= (2 if len(b_label) >= 8 else 1):
            return Impersonation(host, brand, bd, "typosquat", f"'{reg_label}' is {dist} edit(s) from '{b_label}'")
        # 3. brand domain placed in subdomain of an unrelated domain
        if (bd + ".") in (uhost + ".") and not uhost.endswith(bd):
            return Impersonation(host, brand, bd, "brand-in-subdomain",
                                 f"'{bd}' appears inside '{uhost}' but the real owner is '{reg}'")
        # 4. combosquat: brand label glued to other words (hmrc-refund, paypalsecure)
        b_skel = skeleton(b_label)
        tokens = [skeleton(t) for t in reg_label.split("-")]
        glued = (len(b_label) >= 5 and b_label not in GENERIC_LABELS
                 and skeleton(reg_label).startswith(b_skel))
        if len(tokens) > 1 and b_skel in tokens or glued:
            return Impersonation(host, brand, bd, "combosquat",
                                 f"'{reg}' contains the brand name '{b_label}' but is not owned by {brand}")
    return None


# Brand labels that are also everyday words; only flag them when hyphenated.
GENERIC_LABELS = {"office", "outlook", "apple", "amazon", "live", "reuters"}

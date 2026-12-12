"""Explainable phishing analysis of a raw RFC 5322 email.

Rather than handing the user an opaque "spam score", every signal is reported
with a plain-English explanation. The aim is to stop the attack *and* teach
the recipient what to look for next time.

Checks fall into five families:

1. Sender authenticity     SPF / DKIM / DMARC results, From vs Reply-To / Return-Path,
                           display-name spoofing, lookalike sender domains
2. Links                   text-vs-destination mismatch, IP hosts, '@' tricks, shorteners,
                           risky TLDs, lookalike hosts, plain-HTTP credential pages
3. Attachments             executable / script / container / macro formats, double extensions
4. Language                urgency, threats, credential or payment requests, generic greetings
5. Context                 brand mentioned in body but sent from an unrelated domain
"""

from __future__ import annotations

import ipaddress
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ..common.domains import (
    PROTECTED,
    SHORTENERS,
    SUSPICIOUS_TLDS,
    check_impersonation,
    decode_idn,
    registrable,
)
from ..common.findings import Report

URL_RE = re.compile(r"""\b(?:https?://|www\.)[^\s<>"'()]+""", re.I)
DOMAIN_IN_TEXT_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)

RISKY_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "msi",
    "lnk", "iso", "img", "vhd", "one", "html", "htm", "svg", "jar", "cpl", "reg", "chm",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "ace", "cab"}

LANGUAGE_RULES: list[tuple[str, str, str, str, re.Pattern]] = [
    ("urgency", 'Deadlines are used to rush you past your normal caution. Real organisations give you time.', "medium", "Creates artificial urgency",
     re.compile(r"\b(urgent(ly)?|immediately|within (24|48) hours|act now|final (notice|warning|reminder)|"
                r"expires? (today|soon)|last chance|right away|as soon as possible|asap)\b", re.I)),
    ("threat", 'Fear of losing access or getting into trouble is the most common phishing lever.', "medium", "Threatens negative consequences",
     re.compile(r"\b(suspend(ed)?|locked|terminat(e|ed|ion)|disabled?|legal action|penalt(y|ies)|"
                r"court|arrest|fine[sd]?|unusual (sign-?in|activity)|compromised)\b", re.I)),
    ("credentials", 'Banks, HMRC and IT departments never ask you to confirm passwords or card details via an email link.', "high", "Asks you to confirm credentials or personal details",
     re.compile(r"\b(verify|confirm|update|validate|re-?activate)\b.{0,40}\b(account|password|identity|"
                r"details|login|credentials|bank|card|payment information)\b", re.I)),
    ("money", 'Unexpected money is bait. HMRC, for example, never notifies refunds by email.', "medium", "Mentions refunds, prizes or unexpected payments",
     re.compile(r"\b(refund|tax rebate|you have won|prize|lottery|inheritance|compensation|"
                r"unclaimed|owed to you|cashback)\b", re.I)),
    ("payment", "Gift cards, crypto and 'new bank details' are untraceable or irreversible, which is why fraudsters want them.", "high", "Requests unusual payment methods",
     re.compile(r"\b(gift ?cards?|itunes cards?|bitcoin|crypto(currency)?|wire transfer|"
                r"western union|change (of|to) (our )?bank details|new bank details)\b", re.I)),
    ("secrecy", 'Fraudsters isolate you from colleagues who might spot the scam. Verify through a known channel.', "medium", "Asks you to keep it secret or bypass normal process",
     re.compile(r"\b(keep (this )?(confidential|between us)|don'?t tell|do not (call|contact)|"
                r"i'?m in a meeting|can'?t talk)\b", re.I)),
    ("generic", 'Organisations you have an account with usually know your name.', "low", "Uses a generic greeting instead of your name",
     re.compile(r"^\s*(dear (customer|user|client|member|sir/madam|valued customer|account holder))\b",
                re.I | re.M)),
]


class _LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []  # (href, visible text)
        self.forms: list[str] = []
        self._href: str | None = None
        self._text: list[str] = []
        self.text_chunks: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self._href, self._text = a["href"], []
        elif tag == "form":
            self.forms.append(a.get("action") or "")
        elif tag == "input" and (a.get("type") or "").lower() == "password":
            self.forms.append("password-field")

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None

    def handle_data(self, data):
        self.text_chunks.append(data)
        if self._href is not None:
            self._text.append(data)


def _host(url: str) -> str:
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in addr else ""


def _bodies(msg: EmailMessage) -> tuple[str, str]:
    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, UnicodeError):
            content = part.get_payload(decode=True).decode("utf-8", "replace")
        if ctype == "text/plain":
            plain.append(content)
        elif ctype == "text/html":
            html.append(content)
    return "\n".join(plain), "\n".join(html)


def _auth_results(msg: EmailMessage) -> dict[str, str]:
    results: dict[str, str] = {}
    for header in msg.get_all("Authentication-Results", []) or []:
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}=(\w+)", str(header), re.I)
            if m and mech not in results:
                results[mech] = m.group(1).lower()
    if "spf" not in results and msg.get("Received-SPF"):
        results["spf"] = str(msg["Received-SPF"]).split()[0].lower()
    return results


def analyze_message(msg: EmailMessage) -> Report:
    subject = str(msg.get("Subject", "(no subject)"))
    report = Report(subject=f"Email: {subject}")
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    from_dom = _domain_of(from_addr)
    report.meta.update(from_name=from_name, from_address=from_addr, subject=subject)

    _check_sender(msg, report, from_name, from_addr, from_dom)
    plain, html = _bodies(msg)
    extractor = _LinkExtractor()
    if html:
        extractor.feed(html)
    text = plain or " ".join(extractor.text_chunks)
    _check_links(report, plain, extractor, from_dom)
    _check_forms(report, extractor)
    _check_attachments(msg, report)
    _check_language(report, subject + "\n" + text)
    _check_brand_context(report, subject + "\n" + text, from_dom)
    report.meta["links_found"] = len(extractor.links) + len(URL_RE.findall(plain))
    return report


def analyze_email(raw: bytes | str) -> Report:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    return analyze_message(msg)  # type: ignore[arg-type]


# --------------------------------------------------------------------- sender


def _check_sender(msg, report: Report, from_name: str, from_addr: str, from_dom: str) -> None:
    auth = _auth_results(msg)
    report.meta["authentication"] = auth
    if auth.get("dmarc") in {"fail", "reject", "quarantine"}:
        report.add("dmarc", "high", "DMARC check failed",
                   "The sending server is not authorised to send for this domain: the 'From' address is "
                   "very likely forged.", f"dmarc={auth['dmarc']}")
    if auth.get("spf") in {"fail", "softfail"}:
        report.add("spf", "medium", "SPF check failed",
                   "The server that delivered this email is not on the domain's list of permitted senders.",
                   f"spf={auth['spf']}")
    if auth.get("dkim") in {"fail", "invalid"}:
        report.add("dkim", "medium", "DKIM signature invalid",
                   "The cryptographic signature is broken, so the message may have been altered or forged.",
                   f"dkim={auth['dkim']}")
    if not auth:
        report.add("no-auth", "low", "No authentication results",
                   "The email carries no SPF/DKIM/DMARC results, so we cannot confirm who really sent it.")

    imp = check_impersonation(from_dom)
    if imp:
        report.add("sender-lookalike", "critical", f"Sender domain imitates {imp.brand}",
                   f"The email claims to come from '{from_dom}', a {imp.technique} of the real domain "
                   f"'{imp.brand_domain}'. {imp.detail}.", from_addr)

    reply_to = [a for _, a in getaddresses([str(h) for h in msg.get_all("Reply-To", []) or []])]
    for addr in reply_to:
        rdom = _domain_of(addr)
        if rdom and from_dom and registrable(rdom) != registrable(from_dom):
            report.add("reply-to", "medium", "Replies go to a different domain",
                       "Hitting 'reply' would send your answer somewhere other than the apparent sender, a "
                       "common trick in invoice and CEO fraud.", f"From {from_dom} -> Reply-To {rdom}")

    rp = parseaddr(str(msg.get("Return-Path", "")))[1]
    rp_dom = _domain_of(rp)
    if rp_dom and from_dom and registrable(rp_dom) != registrable(from_dom) and auth.get("dmarc") != "pass":
        report.add("return-path", "low", "Envelope sender differs from From address",
                   "The technical sender (Return-Path) belongs to a different organisation than the visible "
                   "From address. Legitimate mailing services do this too, so treat it as a weak signal.",
                   f"{from_dom} vs {rp_dom}")

    # Display-name spoofing: "PayPal Support <random@gmail.com>" or "ceo@company.com <x@evil>"
    if from_name:
        embedded = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", from_name)
        if embedded and registrable(embedded.group(1)) != registrable(from_dom):
            report.add("display-name-address", "high", "Display name contains a different email address",
                       "The friendly name shows one address but the email actually comes from another.",
                       f"'{from_name}' <{from_addr}>")
        lname = from_name.lower()
        for bd, brand in PROTECTED.items():
            if len(brand) >= 3 and re.search(rf"\b{re.escape(brand.lower())}\b", lname):
                if from_dom and registrable(from_dom) != bd and not decode_idn(from_dom).endswith("." + bd) \
                        and not (imp and imp.brand == brand):
                    report.add("display-name-brand", "high", f"Uses the name '{brand}' from an unrelated address",
                               f"The sender calls themselves '{from_name}' but the address is at '{from_dom}', "
                               f"which is not owned by {brand}.", f"'{from_name}' <{from_addr}>")
                break


# ---------------------------------------------------------------------- links


def _check_url(report: Report, url: str, visible: str, from_dom: str, seen: set) -> None:
    host = _host(url)
    if not host or host in seen:
        return
    seen.add(host)
    parts = urlsplit(url if "://" in url else "http://" + url)

    try:
        ipaddress.ip_address(host.strip("[]"))
        report.add("ip-link", "high", "Link points to a raw IP address",
                   "Real organisations link to their domain names, not bare IP addresses.", url)
    except ValueError:
        pass
    if parts.username:
        report.add("userinfo-link", "high", "Link uses the '@' trick",
                   "Everything before '@' in a web address is ignored, so the link only *looks* like it "
                   f"goes to '{parts.username}'. It really goes to '{host}'.", url)
    if registrable(host) in SHORTENERS or host in SHORTENERS:
        report.add("shortener", "low", "Link is hidden behind a URL shortener",
                   "Shorteners hide the real destination. Expand it with a preview service before clicking.", url)
    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        report.add("risky-tld", "medium", f"Link uses the high-abuse '.{tld}' domain ending",
                   "This top-level domain is cheap and heavily used for throwaway phishing sites.", url)
    if host.startswith("xn--") or ".xn--" in host:
        report.add("punycode-link", "medium", "Link uses an internationalised (punycode) domain",
                   f"'{host}' is displayed as '{decode_idn(host)}': foreign characters can imitate familiar names.",
                   url)
    imp = check_impersonation(host)
    if imp:
        report.add("link-lookalike", "critical", f"Link imitates {imp.brand}",
                   f"The link goes to '{host}', a lookalike ({imp.technique}) of '{imp.brand_domain}'. {imp.detail}.", url)

    # Visible text shows one domain but the link goes to another.
    shown = URL_RE.search(visible) or DOMAIN_IN_TEXT_RE.search(visible)
    if shown:
        shown_host = _host(shown.group(0)) or shown.group(0).lower()
        if "." in shown_host and registrable(shown_host) != registrable(host):
            report.add("link-mismatch", "high", "Link text does not match its destination",
                       f"The link says '{shown.group(0)}' but actually goes to '{host}'. Hover before you click.",
                       f"text='{visible[:80]}' href='{url[:120]}'")
    if parts.scheme == "http" and re.search(r"log-?in|sign-?in|verify|account|password|secure", url, re.I):
        report.add("http-login", "medium", "Login-style page served without encryption",
                   "Genuine login pages always use HTTPS.", url)


def _check_links(report: Report, plain: str, extractor: _LinkExtractor, from_dom: str) -> None:
    seen: set[str] = set()
    for href, text in extractor.links:
        if href.lower().startswith(("http", "www.")):
            _check_url(report, href, text, from_dom, seen)
        elif href.lower().startswith(("data:", "javascript:")):
            report.add("script-link", "high", "Link runs code or embeds data",
                       "'data:' and 'javascript:' links can render a fake page without visiting a website.",
                       href[:120])
    for m in URL_RE.finditer(plain):
        _check_url(report, m.group(0), "", from_dom, seen)


def _check_forms(report: Report, extractor: _LinkExtractor) -> None:
    if extractor.forms:
        report.add("embedded-form", "high", "Email contains a form or password field",
                   "Legitimate organisations never ask you to type a password directly into an email.",
                   ", ".join(f for f in extractor.forms if f)[:120])


# ---------------------------------------------------------------- attachments


def _check_attachments(msg: EmailMessage, report: Report) -> None:
    names = []
    for part in msg.walk():
        fn = part.get_filename()
        if not fn:
            continue
        names.append(fn)
        exts = [e.lower() for e in fn.split(".")[1:]]
        ext = exts[-1] if exts else ""
        if ext in RISKY_EXT:
            report.add("risky-attachment", "critical", f"Dangerous attachment type: .{ext}",
                       "This file type can run code or impersonate a web page when opened. Do not open it.", fn)
        elif ext in MACRO_EXT:
            report.add("macro-attachment", "high", "Macro-enabled Office document",
                       "Macros are a classic way to install malware. Never click 'Enable content'.", fn)
        elif ext in ARCHIVE_EXT:
            report.add("archive-attachment", "low", "Compressed attachment",
                       "Archives are used to smuggle malicious files past email filters.", fn)
        if len(exts) >= 2 and exts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "invoice"} \
                and ext in RISKY_EXT | ARCHIVE_EXT:
            report.add("double-extension", "critical", "Attachment hides its real type",
                       f"'{fn}' pretends to be a .{exts[-2]} but is really a .{ext}.", fn)
        if "‮" in fn:
            report.add("rtlo", "critical", "Filename uses right-to-left override",
                       "An invisible Unicode character reverses the filename to disguise its real extension.",
                       repr(fn))
    report.meta["attachments"] = names


# ------------------------------------------------------------------- language


def _check_language(report: Report, text: str) -> None:
    hits = 0
    for check, explanation, sev, title, rx in LANGUAGE_RULES:
        m = rx.search(text)
        if m:
            hits += 1
            report.add(f"lang-{check}", sev, title, explanation,
                       f"“{m.group(0).strip()[:80]}”")
    report.meta["pressure_tactics"] = hits


def _check_brand_context(report: Report, text: str, from_dom: str) -> None:
    if not from_dom:
        return
    low = text.lower()
    for bd, brand in PROTECTED.items():
        if len(brand) < 4:
            continue
        if re.search(rf"\b{re.escape(brand.lower())}\b", low):
            if registrable(from_dom) == bd or decode_idn(from_dom).endswith("." + bd):
                return
            if any(f.check in {"display-name-brand", "sender-lookalike"} for f in report.findings):
                return
            report.add("brand-context", "low", f"Talks about {brand} but isn't sent by {brand}",
                       f"The message references {brand}, yet was sent from '{from_dom}'. That can be fine "
                       "(e.g. a retailer mentioning PayPal), but double-check.", from_dom)
            return

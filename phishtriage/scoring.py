"""Rule-based risk scoring.

Each rule inspects the parsed message and may emit a ``Finding`` with a
weight. Weights are summed (capped at 100) and mapped to a verdict band.
Rules are plain functions so analysts can add, tune or remove them without
touching the rest of the pipeline - every finding explains *why* it fired.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable

from .auth import PASS, AuthVerdicts
from .iocs import (
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    host_of,
    is_ip_host,
    registered_domain,
)
from .parser import ParsedEmail, collapse

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd",
    ".ps1", ".lnk", ".iso", ".img", ".vhd", ".msi", ".jar", ".com", ".cpl", ".one",
}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".ace"}
HTML_ATTACHMENT_EXTENSIONS = {".html", ".htm", ".shtml", ".svg"}

URGENCY_TERMS = [
    "urgent", "immediately", "within 24 hours", "account will be suspended",
    "suspended", "verify your account", "unusual activity", "final notice",
    "action required", "password expires", "confirm your identity", "locked",
]
FINANCIAL_TERMS = [
    "invoice", "payment", "wire transfer", "bank details", "gift card",
    "remittance", "overdue", "refund",
]
CREDENTIAL_TERMS = ["sign in", "log in", "login", "password", "credentials", "verify"]

BRANDS = ["microsoft", "office 365", "outlook", "paypal", "docusign", "hmrc", "amazon", "apple", "dhl", "royal mail"]


@dataclass
class Finding:
    rule: str
    weight: int
    detail: str
    category: str


@dataclass
class Context:
    email: ParsedEmail
    auth: AuthVerdicts
    urls: list[str]


Rule = Callable[[Context], Iterable[Finding]]
RULES: list[Rule] = []


def rule(fn: Rule) -> Rule:
    RULES.append(fn)
    return fn


def _ext(name: str) -> str:
    name = name.lower()
    return name[name.rfind("."):] if "." in name else ""


# --- Authentication -------------------------------------------------------

@rule
def auth_failures(ctx: Context):
    weights = {"spf": 15, "dkim": 15, "dmarc": 25}
    for mech, weight in weights.items():
        result = getattr(ctx.auth, mech)
        if result in {"fail", "softfail", "permerror"}:
            yield Finding(f"{mech}_{result}", weight, f"{mech.upper()} result: {result}", "authentication")
        elif result == "none":
            yield Finding(f"{mech}_missing", weight // 3, f"No {mech.upper()} result recorded", "authentication")


@rule
def dkim_domain_misaligned(ctx: Context):
    d = ctx.auth.dkim_domain
    if ctx.auth.dkim == PASS and d and registered_domain(d) != registered_domain(ctx.email.from_domain):
        yield Finding(
            "dkim_not_aligned", 10,
            f"DKIM signed by {d}, but From domain is {ctx.email.from_domain}", "authentication",
        )


# --- Sender identity ------------------------------------------------------

@rule
def reply_to_mismatch(ctx: Context):
    e = ctx.email
    if e.reply_to and registered_domain(e.reply_to_domain) != registered_domain(e.from_domain):
        yield Finding("reply_to_mismatch", 20, f"Reply-To ({e.reply_to}) differs from From ({e.from_address})", "sender")


@rule
def return_path_mismatch(ctx: Context):
    e = ctx.email
    if e.return_path and registered_domain(e.return_path_domain) != registered_domain(e.from_domain):
        yield Finding(
            "return_path_mismatch", 10,
            f"Return-Path domain ({e.return_path_domain}) differs from From domain ({e.from_domain})", "sender",
        )


@rule
def display_name_spoof(ctx: Context):
    e = ctx.email
    display = e.from_display.lower()
    # A display name that contains an email address for a different domain
    embedded = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", display)
    if embedded and registered_domain(embedded.group(1)) != registered_domain(e.from_domain):
        yield Finding("display_name_address_spoof", 25, f"Display name shows {embedded.group(0)} but sent from {e.from_address}", "sender")
        return
    for brand in BRANDS:
        if brand in display and brand.replace(" ", "") not in e.from_domain.replace("-", ""):
            yield Finding("brand_impersonation", 20, f"Display name '{e.from_display}' claims '{brand}' but sent from {e.from_domain}", "sender")
            return


# --- Links ----------------------------------------------------------------

@rule
def link_text_mismatch(ctx: Context):
    for href, text in ctx.email.html_links:
        shown = re.search(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", text.lower())
        target = host_of(href)
        if shown and target and registered_domain(shown.group(1)) != registered_domain(target):
            yield Finding("deceptive_link", 25, f"Link text shows '{shown.group(1)}' but points to '{target}'", "links")


@rule
def risky_urls(ctx: Context):
    for url in ctx.urls:
        host = host_of(url)
        if not host:
            continue
        if is_ip_host(host):
            yield Finding("ip_url", 20, f"URL uses a raw IP address: {host}", "links")
        if host in URL_SHORTENERS:
            yield Finding("url_shortener", 10, f"URL shortener hides destination: {host}", "links")
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            yield Finding("suspicious_tld", 10, f"High-abuse TLD .{tld}: {host}", "links")
        if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
            yield Finding("userinfo_in_url", 20, f"URL contains '@' to disguise host: {url}", "links")
        if host.startswith("xn--") or ".xn--" in host:
            yield Finding("punycode_domain", 15, f"Internationalised (punycode) domain: {host}", "links")
        if host.count(".") >= 4:
            yield Finding("deep_subdomain", 5, f"Unusually deep subdomain chain: {host}", "links")


# --- Attachments ----------------------------------------------------------

@rule
def risky_attachments(ctx: Context):
    for att in ctx.email.attachments:
        name = att.filename.lower()
        ext = _ext(name)
        stem_ext = _ext(name[: -len(ext)]) if ext else ""
        if ext in DANGEROUS_EXTENSIONS:
            yield Finding("executable_attachment", 40, f"Executable/script attachment: {att.filename}", "attachments")
        elif ext in MACRO_EXTENSIONS:
            yield Finding("macro_attachment", 30, f"Macro-enabled Office attachment: {att.filename}", "attachments")
        elif ext in HTML_ATTACHMENT_EXTENSIONS:
            yield Finding("html_attachment", 25, f"HTML/SVG attachment (common credential-harvest vector): {att.filename}", "attachments")
        elif ext in ARCHIVE_EXTENSIONS:
            yield Finding("archive_attachment", 10, f"Archive attachment may hide payload: {att.filename}", "attachments")
        if stem_ext and stem_ext in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"} and ext not in {".pdf"}:
            yield Finding("double_extension", 25, f"Double extension disguises file type: {att.filename}", "attachments")


# --- Content --------------------------------------------------------------

def _hits(text: str, terms: list[str]) -> list[str]:
    return [t for t in terms if t in text]


@rule
def social_engineering_language(ctx: Context):
    text = collapse(f"{ctx.email.subject} {ctx.email.text_body} {re.sub('<[^>]+>', ' ', ctx.email.html_body)}").lower()
    urgency = _hits(text, URGENCY_TERMS)
    if urgency:
        yield Finding("urgency_language", min(5 * len(urgency), 15), f"Urgency/pressure phrases: {', '.join(urgency[:5])}", "content")
    financial = _hits(text, FINANCIAL_TERMS)
    if financial:
        yield Finding("financial_lure", min(5 * len(financial), 10), f"Financial lure terms: {', '.join(financial[:5])}", "content")
    creds = _hits(text, CREDENTIAL_TERMS)
    if creds and ctx.urls:
        yield Finding("credential_request", 10, f"Asks to sign in/verify alongside links: {', '.join(creds[:5])}", "content")


# --- Verdict --------------------------------------------------------------

BANDS = [(70, "malicious"), (40, "suspicious"), (20, "low-risk"), (0, "clean")]


def score(ctx: Context) -> tuple[int, str, list[Finding]]:
    findings = [f for r in RULES for f in r(ctx)]
    total = min(sum(f.weight for f in findings), 100)
    verdict = next(label for threshold, label in BANDS if total >= threshold)
    return total, verdict, sorted(findings, key=lambda f: -f.weight)

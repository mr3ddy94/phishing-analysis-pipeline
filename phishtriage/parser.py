"""Parse raw RFC 5322 messages (.eml) into a normalised structure."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    md5: str
    sha256: str


@dataclass
class ParsedEmail:
    subject: str
    from_display: str
    from_address: str
    reply_to: str
    return_path: str
    to: list[str]
    date: str
    message_id: str
    received: list[str]
    auth_results: list[str]
    received_spf: list[str]
    text_body: str
    html_body: str
    html_links: list[tuple[str, str]] = field(default_factory=list)  # (href, visible text)
    attachments: list[Attachment] = field(default_factory=list)
    headers: dict[str, list[str]] = field(default_factory=dict)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_address)

    @property
    def reply_to_domain(self) -> str:
        return domain_of(self.reply_to)

    @property
    def return_path_domain(self) -> str:
        return domain_of(self.return_path)


def domain_of(address: str) -> str:
    address = (address or "").strip().strip("<>")
    return address.rsplit("@", 1)[1].lower() if "@" in address else ""


class _LinkExtractor(HTMLParser):
    """Collect <a href> targets along with the text a user actually sees."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


def _html_links(html: str) -> list[tuple[str, str]]:
    extractor = _LinkExtractor()
    try:
        extractor.feed(html)
    except Exception:  # malformed HTML should never stop triage
        pass
    return extractor.links


def _decode_part(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if disposition == "attachment" or filename:
            data = part.get_payload(decode=True) or b""
            attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=ctype,
                    size=len(data),
                    md5=hashlib.md5(data).hexdigest(),  # noqa: S324 - IOC hash, not security use
                    sha256=hashlib.sha256(data).hexdigest(),
                )
            )
        elif ctype == "text/plain":
            text_parts.append(_decode_part(part))
        elif ctype == "text/html":
            html_parts.append(_decode_part(part))

    from_display, from_address = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    html_body = "\n".join(html_parts)

    headers: dict[str, list[str]] = {}
    for key, value in msg.items():
        headers.setdefault(key.lower(), []).append(str(value))

    return ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_display=from_display,
        from_address=from_address.lower(),
        reply_to=reply_to.lower(),
        return_path=return_path.lower(),
        to=[addr for _, addr in getaddresses([str(v) for v in msg.get_all("To", [])])],
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        received=[str(v) for v in msg.get_all("Received", [])],
        auth_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
        received_spf=[str(v) for v in msg.get_all("Received-SPF", [])],
        text_body="\n".join(text_parts),
        html_body=html_body,
        html_links=_html_links(html_body),
        attachments=attachments,
        headers=headers,
    )


_WS = re.compile(r"\s+")


def collapse(text: str) -> str:
    return _WS.sub(" ", text or "").strip()

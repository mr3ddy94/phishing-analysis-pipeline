"""Glue: parse -> authenticate -> extract IOCs -> score -> result dict."""

from __future__ import annotations

import hashlib
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .auth import extract_verdicts
from .iocs import defang, extract_urls, host_of, public_ips_from_received, registered_domain
from .parser import parse_bytes
from .scoring import Context, score

RECOMMENDED_ACTIONS = {
    "malicious": [
        "Quarantine the message and search for other recipients (e.g. Defender Threat Explorer / content search).",
        "Block sender domain, URLs and attachment hashes at the gateway and proxy.",
        "If any user clicked or opened: reset credentials, revoke sessions, check sign-in logs and isolate the endpoint.",
        "Raise an incident ticket and attach this report.",
    ],
    "suspicious": [
        "Hold the message and confirm with the purported sender through a known channel.",
        "Detonate URLs/attachments in a sandbox before release.",
        "Check whether similar messages reached other users.",
    ],
    "low-risk": ["Release if business context checks out; consider user awareness feedback."],
    "clean": ["No action required; close the report and thank the reporter."],
}


def analyse_bytes(raw: bytes, source: str = "<bytes>") -> dict:
    email = parse_bytes(raw)
    auth = extract_verdicts(email.auth_results, email.received_spf)
    urls = extract_urls(email.text_body, email.html_body, *(href for href, _ in email.html_links))
    total, verdict, findings = score(Context(email=email, auth=auth, urls=urls))
    domains = sorted({registered_domain(h) for h in (host_of(u) for u in urls) if h})

    return {
        "meta": {
            "tool": "phishtriage",
            "version": __version__,
            "analysed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": source,
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
        "summary": {"score": total, "verdict": verdict, "finding_count": len(findings)},
        "message": {
            "subject": email.subject,
            "from": f"{email.from_display} <{email.from_address}>".strip(),
            "reply_to": email.reply_to,
            "return_path": email.return_path,
            "to": email.to,
            "date": email.date,
            "message_id": email.message_id,
            "hops": len(email.received),
        },
        "authentication": auth.as_dict(),
        "findings": [asdict(f) for f in findings],
        "iocs": {
            "urls": urls,
            "urls_defanged": [defang(u) for u in urls],
            "domains": domains,
            "sender_ips": public_ips_from_received(email.received),
            "attachments": [asdict(a) for a in email.attachments],
        },
        "recommended_actions": RECOMMENDED_ACTIONS[verdict],
    }


def analyse_file(path: str | Path) -> dict:
    path = Path(path)
    return analyse_bytes(path.read_bytes(), source=path.name)

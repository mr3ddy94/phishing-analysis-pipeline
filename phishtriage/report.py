"""Render analysis results as Markdown, HTML, JSON or a batch CSV summary."""

from __future__ import annotations

import csv
import html
import io
import json

VERDICT_COLOURS = {"malicious": "#c62828", "suspicious": "#ef6c00", "low-risk": "#f9a825", "clean": "#2e7d32"}


def to_json(result: dict) -> str:
    return json.dumps(result, indent=2)


def to_markdown(r: dict) -> str:
    m, s, a, i = r["message"], r["summary"], r["authentication"], r["iocs"]
    dkim_d = f" (d={a['dkim_domain']})" if a["dkim_domain"] else ""
    lines = [
        f"# Phishing Triage Report - {s['verdict'].upper()} ({s['score']}/100)",
        "",
        f"**File:** `{r['meta']['source']}`  ",
        f"**SHA-256:** `{r['meta']['sha256']}`  ",
        f"**Analysed:** {r['meta']['analysed_at']}",
        "",
        "## Message",
        "| Field | Value |",
        "|---|---|",
        f"| Subject | {m['subject']} |",
        f"| From | {m['from']} |",
        f"| Reply-To | {m['reply_to'] or '-'} |",
        f"| Return-Path | {m['return_path'] or '-'} |",
        f"| To | {', '.join(m['to']) or '-'} |",
        f"| Date | {m['date']} |",
        f"| Relay hops | {m['hops']} |",
        "",
        "## Authentication",
        f"SPF: **{a['spf']}** | DKIM: **{a['dkim']}**{dkim_d} | DMARC: **{a['dmarc']}**",
        "",
        "## Findings",
    ]
    if r["findings"]:
        lines += ["| Weight | Category | Rule | Detail |", "|---:|---|---|---|"]
        lines += [f"| {f['weight']} | {f['category']} | `{f['rule']}` | {f['detail']} |" for f in r["findings"]]
    else:
        lines.append("No findings.")
    lines += ["", "## Indicators (defanged)"]
    lines += [f"- URL: `{u}`" for u in i["urls_defanged"]] or ["- No URLs"]
    lines += [f"- Sender IP: `{ip}`" for ip in i["sender_ips"]]
    for att in i["attachments"]:
        lines.append(f"- Attachment: `{att['filename']}` ({att['content_type']}, {att['size']} bytes) SHA-256 `{att['sha256']}`")
    lines += ["", "## Recommended actions"] + [f"{n}. {step}" for n, step in enumerate(r["recommended_actions"], 1)]
    return "\n".join(lines) + "\n"


def to_html(r: dict) -> str:
    e = html.escape
    s, m, a, i = r["summary"], r["message"], r["authentication"], r["iocs"]
    colour = VERDICT_COLOURS.get(s["verdict"], "#555")
    findings = "".join(
        f"<tr><td class=num>{f['weight']}</td><td>{e(f['category'])}</td><td><code>{e(f['rule'])}</code></td><td>{e(f['detail'])}</td></tr>"
        for f in r["findings"]
    ) or "<tr><td colspan=4>No findings</td></tr>"
    iocs = "".join(f"<li><code>{e(u)}</code></li>" for u in i["urls_defanged"]) or "<li>No URLs</li>"
    atts = "".join(f"<li><code>{e(x['filename'])}</code> &ndash; {e(x['sha256'])}</li>" for x in i["attachments"])
    actions = "".join(f"<li>{e(x)}</li>" for x in r["recommended_actions"])
    rows = "".join(
        f"<tr><th>{k}</th><td>{e(str(v) or '-')}</td></tr>"
        for k, v in [("Subject", m["subject"]), ("From", m["from"]), ("Reply-To", m["reply_to"]),
                     ("Return-Path", m["return_path"]), ("To", ", ".join(m["to"])), ("Date", m["date"])]
    )
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8><title>Triage: {e(m['subject'])}</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#222}}
.badge{{display:inline-block;padding:.35rem .8rem;border-radius:6px;color:#fff;background:{colour};font-weight:700}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}}td,th{{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top}}
th{{background:#f5f5f5;width:140px}}.num{{text-align:right;font-weight:700}}code{{font-size:.9em;word-break:break-all}}</style></head><body>
<h1>Phishing Triage Report</h1><p><span class=badge>{e(s['verdict'].upper())} &middot; {s['score']}/100</span></p>
<p><small>{e(r['meta']['source'])} &middot; SHA-256 {e(r['meta']['sha256'])} &middot; {e(r['meta']['analysed_at'])}</small></p>
<h2>Message</h2><table>{rows}</table>
<h2>Authentication</h2><p>SPF <b>{e(a['spf'])}</b> &middot; DKIM <b>{e(a['dkim'])}</b> &middot; DMARC <b>{e(a['dmarc'])}</b></p>
<h2>Findings</h2><table><tr><th>Weight</th><th>Category</th><th>Rule</th><th>Detail</th></tr>{findings}</table>
<h2>Indicators (defanged)</h2><ul>{iocs}{atts}</ul><h2>Recommended actions</h2><ol>{actions}</ol></body></html>"""


def batch_csv(results: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["file", "verdict", "score", "subject", "from", "spf", "dkim", "dmarc", "urls", "attachments", "top_finding"])
    for r in sorted(results, key=lambda x: -x["summary"]["score"]):
        writer.writerow([
            r["meta"]["source"], r["summary"]["verdict"], r["summary"]["score"], r["message"]["subject"],
            r["message"]["from"], r["authentication"]["spf"], r["authentication"]["dkim"], r["authentication"]["dmarc"],
            len(r["iocs"]["urls"]), len(r["iocs"]["attachments"]), r["findings"][0]["detail"] if r["findings"] else "",
        ])
    return buf.getvalue()

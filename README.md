# Phishing Analysis Pipeline

[![CI](https://github.com/mr3ddy94/phishing-analysis-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/mr3ddy94/phishing-analysis-pipeline/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

A Python tool for **repeatable triage of user-reported suspicious emails**. Give it one or more `.eml` files. It parses each message, reads the SPF/DKIM/DMARC verdicts, extracts and defangs indicators, and runs a set of transparent detection rules. The output is a scored verdict with recommended next steps, so the same email always gets the same result no matter which analyst picks it up.

```
$ phishtriage samples/ --out reports/
malicious   100  credential_harvest.eml
malicious   100  invoice_malware.eml
suspicious   63  html_attachment.eml
suspicious   45  bec_gift_cards.eml
clean         0  legit_newsletter.eml
```

## Why I built it

In a SOC or IT security role, the "report phishing" mailbox fills up fast, and manual triage varies from analyst to analyst. Some check headers and some don't. Some defang URLs before pasting them into a ticket and some don't. This pipeline turns the checklist I'd follow by hand into code:

1. **Authentication:** did the receiving server record SPF, DKIM and DMARC as passing? Is the DKIM signature aligned with the From domain?
2. **Sender identity:** do Reply-To and Return-Path point elsewhere? Is there brand impersonation, or an email address hidden in the display name (a classic BEC trick)?
3. **Links:** does the link text differ from where it actually goes? Look for raw-IP URLs, shorteners, high-abuse TLDs, punycode, `user@host` tricks and deep subdomain chains.
4. **Attachments:** executables, macro documents, HTML/SVG credential harvesters, archives and double extensions, with every attachment MD5/SHA-256 hashed for blocking and threat-intel lookups.
5. **Content:** urgency language, financial lures, and requests for credentials alongside links.

Each finding states **why** it fired and carries a weight. The weights add up to a 0–100 score that maps to a verdict band:

| Score | Verdict | Default action |
|---|---|---|
| 70–100 | **malicious** | Quarantine, hunt for other recipients, block IOCs, check for clicks |
| 40–69 | **suspicious** | Hold, verify out of band, sandbox detonation |
| 20–39 | **low-risk** | Release if business context checks out |
| 0–19 | **clean** | Close and thank the reporter |

## Quick start

```bash
git clone https://github.com/mr3ddy94/phishing-analysis-pipeline.git
cd phishing-analysis-pipeline
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

phishtriage samples/credential_harvest.eml          # Markdown report to stdout
phishtriage samples/ --format html --out reports/   # one HTML report per email + summary.csv
phishtriage suspect.eml --format json               # machine-readable, e.g. for a SOAR playbook
phishtriage inbox/ --fail-on suspicious             # exit code 2 if anything hits "suspicious" or worse
pytest -q                                           # run the test suite
```

To get a `.eml` file: in Outlook desktop, drag the message to a folder (Outlook saves it as `.msg`, so use *Save As → Outlook Message Format - Unicode*, or forward it as an attachment from Outlook on the web and download the `.eml`). In Gmail, use *⋮ → Download message*.

## Example output

An extract from the report for `samples/credential_harvest.eml` (full report: [`docs/example-report.md`](docs/example-report.md)):

| Weight | Category | Rule | Detail |
|---:|---|---|---|
| 25 | authentication | `dmarc_fail` | DMARC result: fail |
| 25 | links | `deceptive_link` | Link text shows 'login.microsoftonline.com' but points to 'login.microsoftonline.com.session-check.account-verify.example' |
| 20 | sender | `reply_to_mismatch` | Reply-To (helpdesk-verify@freemail.example) differs from From |
| 20 | sender | `brand_impersonation` | Display name 'Microsoft 365 Security' claims 'microsoft' but sent from m365-alerts.example |
| 20 | links | `ip_url` | URL uses a raw IP address: 198.18.0.77 |

Indicators are **defanged** (`hxxps://evil[.]example`), so they can be pasted into tickets and chat without becoming clickable.

## Architecture

```
 .eml ──► parser.py ──► auth.py ──► iocs.py ──► scoring.py ──► report.py ──► md / html / json / csv
          headers,      SPF/DKIM/   URLs, IPs,   rule engine,    renderers
          bodies,       DMARC from  domains,     weighted
          links,        Auth-Results defanging    findings
          attachments
```

| Module | Responsibility |
|---|---|
| `phishtriage/parser.py` | Parses RFC 5322 messages with the standard library, pulls plain-text and HTML bodies, pairs each `<a href>` with the text the user sees, and hashes attachments |
| `phishtriage/auth.py` | Reads the verdicts the receiving MTA recorded. These are the evidence of record, because DNS may have changed by the time an analyst looks |
| `phishtriage/iocs.py` | URL, domain and IP extraction (public IPs only from `Received` headers) plus defanging |
| `phishtriage/scoring.py` | Detection rules, registered with a decorator, so adding a rule is a single function |
| `phishtriage/report.py` | Markdown, HTML, JSON and batch CSV output |
| `phishtriage/cli.py` | CLI with a `--fail-on` exit code for automation |

### Adding a rule

```python
@rule
def newly_seen_sender(ctx: Context):
    if ctx.email.from_domain not in KNOWN_SENDERS:
        yield Finding("first_time_sender", 10, f"First email from {ctx.email.from_domain}", "sender")
```

## Design decisions

- **No third-party dependencies.** It runs on any machine with Python 3.10+, which matters on locked-down analyst workstations.
- **No network calls.** The tool never visits URLs or opens attachments, so it is safe to run on live phishing. Enrichment (VirusTotal, urlscan.io, AbuseIPDB) is a deliberate next step behind an explicit flag.
- **Explainable, not black-box.** Every point of the score traces back to a named rule and a human-readable reason, which makes it easy to defend a verdict to a user or an auditor.

## Limitations and roadmap

- [ ] Optional threat-intel enrichment (VirusTotal / urlscan.io / AbuseIPDB) behind `--enrich` with API keys from environment variables
- [ ] `.msg` (Outlook) support via `extract-msg`
- [ ] Lookalike-domain detection (edit distance against a protected brand list)
- [ ] Polling a reported-phishing mailbox via Microsoft Graph
- [ ] MITRE ATT&CK tags on findings (T1566.001 / .002)
- The registered-domain logic is a heuristic. Use `tldextract` for full Public Suffix List accuracy.

## Sample data

Everything in [`samples/`](samples/) is **synthetic**. The domains use the reserved `.example` TLD and the attachments are inert placeholder bytes. Regenerate them with `python samples/generate_samples.py`. Never commit real user emails to this repo.

## Licence

MIT. See [LICENSE](LICENSE).

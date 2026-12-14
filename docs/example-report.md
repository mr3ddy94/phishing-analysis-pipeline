# Phishing Triage Report - MALICIOUS (100/100)

**File:** `credential_harvest.eml`  
**SHA-256:** `ac6f4c8cf27b1807248522e125721742b8d5cde4407c3cb0e21388c0308576ce`  
**Analysed:** 2026-12-14T12:00:07+00:00

## Message
| Field | Value |
|---|---|
| Subject | Action required: unusual sign-in activity on your account |
| From | Microsoft 365 Security <no-reply@m365-alerts.example> |
| Reply-To | helpdesk-verify@freemail.example |
| Return-Path | no-reply@m365-alerts.example |
| To | edwin@northwind.example |
| Date | Tue, 08 Dec 2026 06:41:12 +0000 |
| Relay hops | 1 |

## Authentication
SPF: **softfail** | DKIM: **none** | DMARC: **fail**

## Findings
| Weight | Category | Rule | Detail |
|---:|---|---|---|
| 25 | authentication | `dmarc_fail` | DMARC result: fail |
| 25 | links | `deceptive_link` | Link text shows 'login.microsoftonline.com' but points to 'login.microsoftonline.com.session-check.account-verify.example' |
| 20 | sender | `reply_to_mismatch` | Reply-To (helpdesk-verify@freemail.example) differs from From (no-reply@m365-alerts.example) |
| 20 | sender | `brand_impersonation` | Display name 'Microsoft 365 Security' claims 'microsoft' but sent from m365-alerts.example |
| 20 | links | `ip_url` | URL uses a raw IP address: 198.18.0.77 |
| 15 | authentication | `spf_softfail` | SPF result: softfail |
| 15 | content | `urgency_language` | Urgency/pressure phrases: immediately, within 24 hours, account will be suspended, suspended, verify your account |
| 10 | links | `url_shortener` | URL shortener hides destination: bit.ly |
| 10 | content | `credential_request` | Asks to sign in/verify alongside links: sign in, login, verify |
| 5 | authentication | `dkim_missing` | No DKIM result recorded |
| 5 | links | `deep_subdomain` | Unusually deep subdomain chain: login.microsoftonline.com.session-check.account-verify.example |

## Indicators (defanged)
- URL: `hxxp://198[.]18[.]0[.]77/owa/login[.]php`
- URL: `hxxp://login[.]microsoftonline[.]com[.]session-check[.]account-verify[.]example/auth`
- URL: `hxxps://login[.]microsoftonline[.]com`
- URL: `hxxps://bit[.]ly/3xVerify`
- Sender IP: `185.220.101.47`

## Recommended actions
1. Quarantine the message and search for other recipients (e.g. Defender Threat Explorer / content search).
2. Block sender domain, URLs and attachment hashes at the gateway and proxy.
3. If any user clicked or opened: reset credentials, revoke sessions, check sign-in logs and isolate the endpoint.
4. Raise an incident ticket and attach this report.


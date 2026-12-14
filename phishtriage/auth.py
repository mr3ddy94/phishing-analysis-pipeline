"""Extract SPF / DKIM / DMARC verdicts recorded by the receiving mail server.

We deliberately *read* the verdicts the receiving MTA stamped into
``Authentication-Results`` / ``Received-SPF`` rather than re-running the
checks: the analyst usually receives the message after delivery, when DNS
records may have changed, and the MTA's verdict is the evidence of record.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_SPF_HEADER = re.compile(r"^\s*([a-z]+)", re.IGNORECASE)
_DKIM_DOMAIN = re.compile(r"header\.d\s*=\s*([a-z0-9.\-]+)", re.IGNORECASE)

PASS = "pass"
UNKNOWN = "none"


@dataclass
class AuthVerdicts:
    spf: str = UNKNOWN
    dkim: str = UNKNOWN
    dmarc: str = UNKNOWN
    dkim_domain: str = ""

    def as_dict(self) -> dict[str, str]:
        return {"spf": self.spf, "dkim": self.dkim, "dmarc": self.dmarc, "dkim_domain": self.dkim_domain}


def extract_verdicts(auth_results: list[str], received_spf: list[str]) -> AuthVerdicts:
    verdicts = AuthVerdicts()
    # The top-most Authentication-Results header is added by the final
    # (trusted) receiving server, so it takes precedence.
    for header in auth_results[:1] or []:
        for mech, result in _RESULT.findall(header):
            mech, result = mech.lower(), result.lower()
            if getattr(verdicts, mech) == UNKNOWN:
                setattr(verdicts, mech, result)
        match = _DKIM_DOMAIN.search(header)
        if match:
            verdicts.dkim_domain = match.group(1).lower()

    if verdicts.spf == UNKNOWN and received_spf:
        match = _SPF_HEADER.match(received_spf[0])
        if match:
            verdicts.spf = match.group(1).lower()
    return verdicts

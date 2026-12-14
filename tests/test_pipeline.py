from pathlib import Path

import pytest

from phishtriage import analyse_file
from phishtriage.auth import extract_verdicts
from phishtriage.cli import main
from phishtriage.iocs import defang, extract_urls, public_ips_from_received, registered_domain

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def rules(result):
    return {f["rule"] for f in result["findings"]}


@pytest.mark.parametrize(
    "name, verdict",
    [
        ("legit_newsletter.eml", "clean"),
        ("credential_harvest.eml", "malicious"),
        ("invoice_malware.eml", "malicious"),
        ("html_attachment.eml", "suspicious"),
        ("bec_gift_cards.eml", "suspicious"),
    ],
)
def test_sample_verdicts(name, verdict):
    assert analyse_file(SAMPLES / name)["summary"]["verdict"] == verdict


def test_credential_harvest_findings():
    r = analyse_file(SAMPLES / "credential_harvest.eml")
    assert {"dmarc_fail", "deceptive_link", "reply_to_mismatch", "ip_url", "url_shortener", "brand_impersonation"} <= rules(r)
    assert r["iocs"]["sender_ips"] == ["185.220.101.47"]


def test_invoice_attachment_detected_and_hashed():
    r = analyse_file(SAMPLES / "invoice_malware.eml")
    assert {"executable_attachment", "double_extension", "return_path_mismatch"} <= rules(r)
    att = r["iocs"]["attachments"][0]
    assert att["filename"] == "INV-20931.pdf.exe"
    assert len(att["sha256"]) == 64


def test_bec_display_name_spoof():
    r = analyse_file(SAMPLES / "bec_gift_cards.eml")
    assert "display_name_address_spoof" in rules(r)
    assert "financial_lure" in rules(r)


def test_html_attachment_and_dkim_alignment():
    r = analyse_file(SAMPLES / "html_attachment.eml")
    assert {"html_attachment", "dkim_not_aligned", "brand_impersonation"} <= rules(r)


def test_clean_email_has_no_findings():
    r = analyse_file(SAMPLES / "legit_newsletter.eml")
    assert r["findings"] == []
    assert r["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass", "dkim_domain": "contoso.example"}


def test_extract_verdicts_falls_back_to_received_spf():
    v = extract_verdicts([], ["Fail (sender not permitted) receiver=mx"])
    assert v.spf == "fail" and v.dkim == "none"


def test_ioc_helpers():
    assert extract_urls("go to https://a.example/x. now", "https://a.example/x") == ["https://a.example/x"]
    assert registered_domain("mail.hmrc.gov.uk") == "hmrc.gov.uk"
    assert registered_domain("a.b.example.com") == "example.com"
    assert defang("https://evil.example/a") == "hxxps://evil[.]example/a"
    assert public_ips_from_received(["from x [10.0.0.1] by y", "from z [8.8.8.8] by y"]) == ["8.8.8.8"]


def test_cli_writes_reports_and_gates(tmp_path):
    code = main([str(SAMPLES), "-o", str(tmp_path), "-f", "html", "--fail-on", "malicious"])
    assert code == 2
    assert (tmp_path / "summary.csv").read_text().count("\n") == 6  # header + 5 samples
    assert "<html" in (tmp_path / "credential_harvest.html").read_text()
    assert main([str(SAMPLES / "legit_newsletter.eml"), "--fail-on", "suspicious"]) == 0

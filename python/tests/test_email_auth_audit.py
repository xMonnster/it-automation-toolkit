import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import email_auth_audit as ea

ZONE = {
    "good.example": ["v=spf1 include:spf.protection.outlook.com -all", "MS=ms123"],
    "spf.protection.outlook.com": ["v=spf1 ip4:40.92.0.0/15 -all"],
    "_dmarc.good.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@good.example"],
    "selector1._domainkey.good.example": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
    "bad.example": ["v=spf1 +all", "v=spf1 -all"],
    "_dmarc.bad.example": ["v=DMARC1; p=none"],
    "deep.example": ["v=spf1 " + " ".join(f"include:i{n}.example" for n in range(6)) + " -all"],
    **{f"i{n}.example": ["v=spf1 a mx -all"] for n in range(6)},
    "_dmarc.deep.example": ["v=DMARC1; p=quarantine; pct=50; rua=mailto:x@deep.example"],
}


def resolve(name):
    return ZONE.get(name, [])


def statuses(report):
    return {f.check: f.status for f in report.findings}


def test_good_domain_passes():
    r = ea.audit("good.example", resolve, ["selector1"])
    assert not r.failed
    assert statuses(r) == {"SPF": "PASS", "SPF lookups": "PASS", "DMARC": "PASS", "DKIM selector1": "PASS"}


def test_duplicate_spf_and_monitoring_dmarc():
    r = ea.audit("bad.example", resolve, [])
    s = statuses(r)
    assert s["SPF"] == "FAIL"
    assert s["DMARC"] == "WARN"
    assert s["DMARC reports"] == "WARN"


def test_spf_lookup_limit_is_counted_recursively():
    # 6 includes + (a + mx) in each = 18 lookups
    assert ea.count_spf_lookups("deep.example", resolve) == 18
    r = ea.audit("deep.example", resolve, [])
    assert statuses(r)["SPF lookups"] == "FAIL"
    assert statuses(r)["DMARC"] == "WARN"  # pct=50


def test_missing_records(capsys):
    assert ea.main(["nothing.example", "--dkim-selectors", ""], resolve=resolve) == 1
    out = capsys.readouterr().out
    assert "no SPF record" in out and "no DMARC record" in out

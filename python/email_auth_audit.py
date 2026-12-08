#!/usr/bin/env python3
"""Audit e-mail authentication (SPF, DKIM, DMARC) for one or more domains.

Catches the problems that actually break mail delivery or allow spoofing:
  * SPF missing, duplicated, ending in +all/?all, or over the 10 DNS-lookup limit (RFC 7208)
  * DMARC missing, p=none (monitor only), no aggregate reports (rua)
  * DKIM selectors not published (selector1/selector2 for Microsoft 365, google for Workspace)

    python3 email_auth_audit.py contoso.com fabrikam.com
    python3 email_auth_audit.py contoso.com --dkim-selectors selector1,selector2 --json
Exit code 1 if any domain has a FAIL.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

Resolver = Callable[[str], list[str]]  # name -> list of TXT strings

SPF_LOOKUP_LIMIT_TERMS = ("include:", "exists:", "redirect=", "a:", "a/", "mx:", "mx/", "ptr:")
SPF_LOOKUP_LIMIT = 10


@dataclass
class Finding:
    check: str
    status: str  # PASS / WARN / FAIL
    detail: str


@dataclass
class DomainReport:
    domain: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, check: str, status: str, detail: str) -> None:
        self.findings.append(Finding(check, status, detail))

    @property
    def failed(self) -> bool:
        return any(f.status == "FAIL" for f in self.findings)


def dns_txt(name: str) -> list[str]:
    import dns.resolver  # imported lazily so tests do not need dnspython

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    return [b"".join(r.strings).decode() for r in answers]


def spf_record(domain: str, resolve: Resolver) -> list[str]:
    return [t for t in resolve(domain) if t.lower().startswith("v=spf1")]


def count_spf_lookups(domain: str, resolve: Resolver, seen: set[str] | None = None) -> int:
    """Recursively count DNS-querying mechanisms, as receivers do."""
    seen = seen if seen is not None else set()
    if domain in seen:
        return 0
    seen.add(domain)
    records = spf_record(domain, resolve)
    if not records:
        return 0
    total = 0
    for term in records[0].split()[1:]:
        t = term.lstrip("+-~?").lower()
        # exact mechanism match - "all" must not be mistaken for "a"
        if t in ("a", "mx", "ptr") or t.startswith(SPF_LOOKUP_LIMIT_TERMS):
            total += 1
            if t.startswith(("include:", "redirect=")):
                target = t.split(":", 1)[1] if ":" in t else t.split("=", 1)[1]
                total += count_spf_lookups(target, resolve, seen)
    return total


def check_spf(report: DomainReport, resolve: Resolver) -> None:
    records = spf_record(report.domain, resolve)
    if not records:
        report.add("SPF", "FAIL", "no SPF record - anyone can send as this domain")
        return
    if len(records) > 1:
        report.add("SPF", "FAIL", f"{len(records)} SPF records - receivers treat this as permerror")
        return
    record = records[0]
    terms = record.split()
    qualifier = terms[-1].lower() if terms[-1].lower().endswith("all") else None
    if qualifier in ("+all", "all", "?all"):
        report.add("SPF", "FAIL", f"ends with {qualifier} - SPF does not protect anything")
    elif qualifier is None and not any(t.startswith("redirect=") for t in terms):
        report.add("SPF", "WARN", "no 'all' mechanism at the end")
    else:
        report.add("SPF", "PASS", record)

    lookups = count_spf_lookups(report.domain, resolve)
    if lookups > SPF_LOOKUP_LIMIT:
        report.add("SPF lookups", "FAIL", f"{lookups} DNS lookups (limit {SPF_LOOKUP_LIMIT}) - permerror")
    elif lookups >= SPF_LOOKUP_LIMIT - 2:
        report.add("SPF lookups", "WARN", f"{lookups} DNS lookups - close to the limit of {SPF_LOOKUP_LIMIT}")
    else:
        report.add("SPF lookups", "PASS", f"{lookups} DNS lookups")


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def check_dmarc(report: DomainReport, resolve: Resolver) -> None:
    records = [t for t in resolve(f"_dmarc.{report.domain}") if t.lower().startswith("v=dmarc1")]
    if not records:
        report.add("DMARC", "FAIL", "no DMARC record")
        return
    tags = parse_tags(records[0])
    policy = tags.get("p", "").lower()
    if policy == "reject":
        report.add("DMARC", "PASS", "p=reject")
    elif policy == "quarantine":
        pct = tags.get("pct", "100")
        status = "PASS" if pct == "100" else "WARN"
        report.add("DMARC", status, f"p=quarantine pct={pct}")
    elif policy == "none":
        report.add("DMARC", "WARN", "p=none - monitoring only, spoofed mail is still delivered")
    else:
        report.add("DMARC", "FAIL", f"invalid policy '{policy}'")
    if "rua" not in tags:
        report.add("DMARC reports", "WARN", "no rua= - you will not see who sends as your domain")


def check_dkim(report: DomainReport, resolve: Resolver, selectors: list[str]) -> None:
    for sel in selectors:
        name = f"{sel}._domainkey.{report.domain}"
        records = resolve(name)
        if any("p=" in r for r in records):
            report.add(f"DKIM {sel}", "PASS", "public key published")
        else:
            report.add(f"DKIM {sel}", "WARN", f"no key at {name} (CNAME to the provider expected)")


def audit(domain: str, resolve: Resolver, selectors: list[str]) -> DomainReport:
    report = DomainReport(domain.lower().strip("."))
    check_spf(report, resolve)
    check_dmarc(report, resolve)
    check_dkim(report, resolve, selectors)
    return report


def main(argv: list[str] | None = None, resolve: Resolver = dns_txt) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("domains", nargs="+")
    parser.add_argument("--dkim-selectors", default="selector1,selector2")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    selectors = [s for s in args.dkim_selectors.split(",") if s]
    reports = [audit(d, resolve, selectors) for d in args.domains]

    if args.json:
        print(json.dumps([asdict(r) for r in reports], indent=2))
    else:
        for r in reports:
            print(f"\n{r.domain}")
            for f in r.findings:
                print(f"  {f.status:<5} {f.check:<14} {f.detail}")
    return 1 if any(r.failed for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())

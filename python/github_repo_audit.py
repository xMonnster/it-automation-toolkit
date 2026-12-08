#!/usr/bin/env python3
"""Audit security settings of every repository in a GitHub organisation (or user account).

Checks the things auditors and security teams ask about:
  * default branch protected (branch protection or a ruleset) with required reviews
  * secret scanning + push protection enabled
  * Dependabot security updates enabled
  * repository not stale (no push for --stale-days) - candidates for archiving
  * visibility (flags public repos in an org for review)

    GITHUB_TOKEN=... python3 github_repo_audit.py --org my-org --csv audit.csv
Read-only: the token needs only `repo` read / `security_events` read (fine-grained: Administration: read).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime

API = "https://api.github.com"
Fetch = Callable[[str], object]  # path -> parsed JSON (or None for 404)


def make_fetch(token: str) -> Fetch:
    def fetch(path: str) -> object:
        req = urllib.request.Request(  # noqa: S310 - fixed https API base
            f"{API}{path}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "github-repo-audit",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 404):  # not enabled / no permission to see it
                return None
            raise

    return fetch


def list_repos(fetch: Fetch, owner: str, is_org: bool) -> list[dict]:
    repos, page = [], 1
    base = f"/orgs/{owner}/repos" if is_org else f"/users/{owner}/repos"
    while True:
        batch = fetch(f"{base}?per_page=100&page={page}&type=all") or []
        repos.extend(batch)
        if len(batch) < 100:
            return repos
        page += 1


def default_branch_protected(fetch: Fetch, repo: dict) -> tuple[bool, int]:
    """Returns (protected, required approving reviews). Rulesets take precedence over classic protection."""
    full, branch = repo["full_name"], repo["default_branch"]
    rules = fetch(f"/repos/{full}/rules/branches/{branch}") or []
    reviews = [r for r in rules if r.get("type") == "pull_request"]
    if reviews:
        return True, int(reviews[0].get("parameters", {}).get("required_approving_review_count", 0))
    if any(r.get("type") in ("non_fast_forward", "deletion") for r in rules):
        return True, 0
    prot = fetch(f"/repos/{full}/branches/{branch}/protection")
    if prot:
        req = prot.get("required_pull_request_reviews") or {}
        return True, int(req.get("required_approving_review_count", 0))
    return False, 0


def audit_repo(fetch: Fetch, repo: dict, now: datetime, stale_days: int, min_reviews: int = 1) -> dict:
    full = repo["full_name"]
    if "security_and_analysis" not in repo:  # list endpoints omit it - fetch the full repo object
        repo = {**repo, **(fetch(f"/repos/{full}") or {})}
    security = repo.get("security_and_analysis") or {}

    def enabled(key: str) -> bool:
        return (security.get(key) or {}).get("status") == "enabled"

    protected, reviews = default_branch_protected(fetch, repo) if not repo.get("archived") else (True, 0)
    pushed = (
        datetime.fromisoformat(repo["pushed_at"].replace("Z", "+00:00")) if repo.get("pushed_at") else None
    )
    idle_days = (now - pushed).days if pushed else None

    issues = []
    if not repo.get("archived"):
        if not protected:
            issues.append("default branch unprotected")
        elif reviews < min_reviews:
            issues.append(f"{reviews} required reviews (expected {min_reviews})")
        if not enabled("secret_scanning"):
            issues.append("secret scanning off")
        elif not enabled("secret_scanning_push_protection"):
            issues.append("push protection off")
        if not enabled("dependabot_security_updates"):
            issues.append("dependabot security updates off")
        if idle_days is not None and idle_days > stale_days:
            issues.append(f"stale ({idle_days}d) - archive?")
    return {
        "repo": full,
        "visibility": repo.get("visibility", "private" if repo.get("private") else "public"),
        "archived": bool(repo.get("archived")),
        "protected": protected,
        "required_reviews": reviews,
        "idle_days": idle_days,
        "issues": "; ".join(issues),
    }


def main(argv: list[str] | None = None, fetch: Fetch | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    who = parser.add_mutually_exclusive_group(required=True)
    who.add_argument("--org")
    who.add_argument("--user")
    parser.add_argument("--stale-days", type=int, default=365)
    parser.add_argument(
        "--min-reviews",
        type=int,
        default=1,
        help="required approvals on the default branch (0 for solo repos)",
    )
    parser.add_argument("--csv")
    args = parser.parse_args(argv)

    if fetch is None:
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            parser.error("set GITHUB_TOKEN (e.g. GITHUB_TOKEN=$(gh auth token))")
        fetch = make_fetch(token)

    now = datetime.now(UTC)
    repos = list_repos(fetch, args.org or args.user, is_org=bool(args.org))
    rows = [audit_repo(fetch, r, now, args.stale_days, args.min_reviews) for r in repos]
    rows.sort(key=lambda r: (r["issues"] == "", r["repo"]))

    for r in rows:
        mark = "OK  " if not r["issues"] else "FIX "
        print(f"{mark}{r['repo']:<45} {r['visibility']:<8} {r['issues']}")
    with_issues = sum(1 for r in rows if r["issues"])
    print(f"\n{with_issues}/{len(rows)} repositories need attention")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["repo"])
            writer.writeheader()
            writer.writerows(rows)
    return 1 if with_issues else 0


if __name__ == "__main__":
    sys.exit(main())

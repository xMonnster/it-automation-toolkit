import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import github_repo_audit as ga

NOW = datetime(2026, 12, 1, tzinfo=UTC)
ENABLED = {"status": "enabled"}


def repo(name, **kw):
    base = {
        "full_name": f"org/{name}",
        "default_branch": "main",
        "visibility": "private",
        "archived": False,
        "pushed_at": "2026-11-20T10:00:00Z",
        "security_and_analysis": {
            "secret_scanning": ENABLED,
            "secret_scanning_push_protection": ENABLED,
            "dependabot_security_updates": ENABLED,
        },
    }
    base.update(kw)
    return base


API = {
    "/repos/org/ruleset/rules/branches/main": [
        {"type": "pull_request", "parameters": {"required_approving_review_count": 1}}
    ],
    "/repos/org/classic/rules/branches/main": [],
    "/repos/org/classic/branches/main/protection": {
        "required_pull_request_reviews": {"required_approving_review_count": 2}
    },
    "/repos/org/open/rules/branches/main": [],
}


def fetch(path):
    return API.get(path)


def test_ruleset_protection_is_detected():
    row = ga.audit_repo(fetch, repo("ruleset"), NOW, 365)
    assert row["protected"] and row["required_reviews"] == 1 and row["issues"] == ""


def test_classic_protection_is_detected():
    assert ga.audit_repo(fetch, repo("classic"), NOW, 365)["required_reviews"] == 2


def test_unprotected_stale_repo_without_scanning():
    r = repo("open", pushed_at="2024-01-01T00:00:00Z", security_and_analysis={})
    issues = ga.audit_repo(fetch, r, NOW, 365)["issues"]
    assert "default branch unprotected" in issues
    assert "secret scanning off" in issues
    assert "stale" in issues


def test_archived_repos_are_not_flagged():
    r = repo("old", archived=True, security_and_analysis={})
    assert ga.audit_repo(fetch, r, NOW, 365)["issues"] == ""


def test_main_lists_and_exits_nonzero(capsys):
    pages = {"/orgs/org/repos?per_page=100&page=1&type=all": [repo("ruleset"), repo("open")]}
    rc = ga.main(["--org", "org"], fetch=lambda p: pages.get(p, API.get(p)))
    assert rc == 1
    assert "1/2 repositories need attention" in capsys.readouterr().out


def test_min_reviews_threshold():
    r = repo("ruleset")  # 1 required review
    assert ga.audit_repo(fetch, r, NOW, 365, min_reviews=2)["issues"] == "1 required reviews (expected 2)"
    assert ga.audit_repo(fetch, r, NOW, 365, min_reviews=0)["issues"] == ""

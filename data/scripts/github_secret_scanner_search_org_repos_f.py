#!/usr/bin/env python3
"""
CATEGORY: OSINT, RECON, SECURITY
TECHNIQUES: GitHub REST API enumeration, regex secret pattern detection, workflow file analysis
CHAIN_CONTRIBUTIONS: Integrates commit diff scanning, GitHub Actions workflow inspection, and repository file content search to provide comprehensive secret discovery across an organization.
"""

import argparse
import json
import os
import sys
import time
import re
from typing import List, Dict, Any, Optional

import requests

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()


# -------------------- Constants --------------------
VERSION = "1.0.0"
# Overridable so the control can point the same code at a fake API: a scanner
# that can only be tested against the live GitHub is a scanner with no positive
# control, which is how it stayed unmeasured while reporting nothing.
API_BASE = os.environ.get("ARSENAL_GITHUB_API", "https://api.github.com")
REQUEST_TIMEOUT = 10  # seconds
RATE_LIMIT_DELAY = 0.5  # seconds between API calls

# -------------------- Secret Patterns --------------------
SECRET_REGEXES = {
    "aws_access_key_id": re.compile(r"AKIA[0-9A-Z]{16}"),
    "aws_secret_access_key": re.compile(r"(?i)aws_secret_access_key[^=]*=[^\"'\n]*[\"'][A-Za-z0-9/+=]{40}[\"']"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z-_]{35}"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}"),
    "generic_api_key": re.compile(r"(?i)api[_-]?key[^=]*=[^\"'\n]*[\"'][A-Za-z0-9/+=]{20,}[\"']"),
    "generic_password": re.compile(r"(?i)password[^=]*=[^\"'\n]*[\"'][^\"'\n]{6,}[\"']"),
    "generic_secret": re.compile(r"(?i)secret[^=]*=[^\"'\n]*[\"'][^\"'\n]{6,}[\"']"),
}

# -------------------- Helper Functions --------------------
def safe_request(method: str, url: str, headers: Dict[str, str], params: Optional[Dict[str, Any]] = None) -> Optional[requests.Response]:
    """Perform a HTTP request with timeout, error handling and rate limiting."""
    try:
        response = requests.request(method, url, headers=headers, params=params, timeout=REQUEST_TIMEOUT)
        time.sleep(RATE_LIMIT_DELAY)
        if response.status_code == 403 and 'X-RateLimit-Remaining' in response.headers and response.headers['X-RateLimit-Remaining'] == '0':
            reset = int(response.headers.get('X-RateLimit-Reset', time.time() + 60))
            wait = max(reset - int(time.time()), 0) + 5
            sys.stderr.write(f"[!] Rate limit exceeded, sleeping for {wait}s\n")
            time.sleep(wait)
            return safe_request(method, url, headers, params)
        if response.status_code == 404:
            # A path that is not there is an answer, not a failure: most
            # repositories have no .github/workflows and no .env. Counting those
            # as failures made a clean organisation report sixteen failed
            # requests and buried the real ones.
            return None
        response.raise_for_status()
        return response
    except requests.RequestException as e:
        # Recorded as well as logged: a repository that could not be read is not a
        # repository with no secrets.
        REQUEST_FAILURES.append({"check": "request", "message": "%s: %s" % (url, e)})
        sys.stderr.write(f"[!] Request error for {url}: {e}\n")
        return None

REQUEST_FAILURES = []


def mask(value: str) -> str:
    """A matched secret is still a secret: the report shows where it is, not what."""
    text = str(value or "")
    if len(text) <= 12:
        return text[:2] + "..." if text else ""
    return "%s...%s" % (text[:6], text[-4:])


def as_findings(raw):
    """The scanner's rows carry the secret itself in the snippet.

    They went out unmasked, and with no title and no severity, so a live token in
    a workflow file read as an info-level row with the token printed in it.
    """
    out = []
    for item in raw:
        secret_type = str(item.get("type") or "secret")
        where = str(item.get("location") or item.get("repo") or "")
        out.append(_contract.finding(
            title="%s committed to %s" % (secret_type.replace("_", " "), where),
            severity="high",
            kind="github_secret_%s" % secret_type,
            detail="a %s pattern matched at %s" % (secret_type.replace("_", " "), where),
            checked="read %s and matched the %s pattern" % (where, secret_type),
            evidence_items=[_contract.evidence(
                "source", where, mask(item.get("snippet") or ""))],
            why_it_matters="A committed credential is in the clone, the fork and the "
                           "history, even after it is deleted.",
            remediation="Rotate the credential and load it from a secret store.",
        ))
    return out


def extract_secrets(text: str) -> List[Dict[str, str]]:
    """Return list of detected secrets with type and snippet."""
    findings = []
    for secret_type, regex in SECRET_REGEXES.items():
        for match in regex.finditer(text):
            findings.append({
                "type": secret_type,
                "snippet": match.group(0).strip()
            })
    return findings

def paginate(url: str, headers: Dict[str, str], params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Collect all pages of a GitHub API list endpoint."""
    results = []
    page = 1
    while True:
        paged_params = dict(params or {})
        paged_params.update({"per_page": 100, "page": page})
        resp = safe_request("GET", url, headers, paged_params)
        if resp is None:
            break
        data = resp.json()
        if not isinstance(data, list):
            break
        results.extend(data)
        if len(data) < 100:
            break
        page += 1
    return results

# -------------------- Core Scanning Logic --------------------
def scan_repository(owner: str, repo: str, token: str) -> Dict[str, Any]:
    """Scan a single repository for secrets in commits, workflow files, and root files."""
    headers = {"Authorization": f"token {token}", "Accept": "application/vnd.github.v3+json"}
    findings = []

    # 1. Scan recent commits (last 30 days)
    commits_url = f"{API_BASE}/repos/{owner}/{repo}/commits"
    commits = paginate(commits_url, headers, {"since": (time.time() - 30*24*60*60)})
    for commit in commits:
        sha = commit.get("sha")
        if not sha:
            continue
        commit_detail_url = f"{API_BASE}/repos/{owner}/{repo}/commits/{sha}"
        resp = safe_request("GET", commit_detail_url, headers)
        if resp is None:
            continue
        commit_data = resp.json()
        files = commit_data.get("files", [])
        for f in files:
            patch = f.get("patch", "")
            if not patch:
                continue
            secret_hits = extract_secrets(patch)
            for hit in secret_hits:
                findings.append({
                    "repo": f"{owner}/{repo}",
                    "location": f"commit:{sha}:{f.get('filename')}",
                    "type": hit["type"],
                    "snippet": hit["snippet"]
                })

    # 2. Scan GitHub Actions workflow files
    workflows_url = f"{API_BASE}/repos/{owner}/{repo}/contents/.github/workflows"
    resp = safe_request("GET", workflows_url, headers)
    if resp and resp.status_code == 200:
        workflow_files = resp.json()
        if isinstance(workflow_files, list):
            for wf in workflow_files:
                if wf.get("type") != "file":
                    continue
                dl_url = wf.get("download_url")
                if not dl_url:
                    continue
                wf_resp = safe_request("GET", dl_url, headers)
                if wf_resp is None:
                    continue
                content = wf_resp.text
                secret_hits = extract_secrets(content)
                for hit in secret_hits:
                    findings.append({
                        "repo": f"{owner}/{repo}",
                        "location": f"workflow:{wf.get('name')}",
                        "type": hit["type"],
                        "snippet": hit["snippet"]
                    })

    # 3. Scan root-level configuration files (e.g., .env, config.yml, *.json)
    root_files = [" .env", "env", ".env", "config.yml", "config.yaml", "settings.py", "settings.json"]
    for filename in root_files:
        file_url = f"{API_BASE}/repos/{owner}/{repo}/contents/{filename}"
        resp = safe_request("GET", file_url, headers)
        if resp and resp.status_code == 200:
            file_data = resp.json()
            if file_data.get("encoding") == "base64":
                import base64
                try:
                    decoded = base64.b64decode(file_data.get("content", "")).decode('utf-8', errors='ignore')
                except Exception:
                    continue
                secret_hits = extract_secrets(decoded)
                for hit in secret_hits:
                    findings.append({
                        "repo": f"{owner}/{repo}",
                        "location": f"file:{filename}",
                        "type": hit["type"],
                        "snippet": hit["snippet"]
                    })

    return {
        "repo": f"{owner}/{repo}",
        "findings": findings,
        "status": "completed"
    }

def scan_organization(org: str, token: str) -> Dict[str, Any]:
    """Enumerate all repos in an organization and scan each."""
    headers = {"Authorization": f"token {token}", "Accept": "application/vnd.github.v3+json"}
    repos_url = f"{API_BASE}/orgs/{org}/repos"
    repos = paginate(repos_url, headers)
    all_findings = []
    for repo in repos:
        name = repo.get("name")
        if not name:
            continue
        result = scan_repository(org, name, token)
        all_findings.extend(result.get("findings", []))
    return _finish(org, all_findings, len(repos))

def _finish(target, raw_findings, repos_scanned):
    """One report shape for both entry points."""
    findings = as_findings(raw_findings)
    diagnostics = list(REQUEST_FAILURES)[:20]
    if not repos_scanned and diagnostics:
        # The listing itself failed, so no repository was ever named. That reported
        # "completed" with 0 repositories read, which reads as a clean organisation
        # and is the same defect as a clean verdict on a 404 page.
        return _contract.not_checked(
            tool="gh_secret_scanner", target=target,
            reason=("the repository list could not be read, so nothing was scanned "
                    "(%d request(s) failed: %s)"
                    % (len(REQUEST_FAILURES), diagnostics[0].get("message", "")[:160])),
            check="request", results={"repositories": 0})
    if repos_scanned and len(diagnostics) >= repos_scanned and not raw_findings:
        return _contract.not_checked(
            tool="gh_secret_scanner", target=target,
            reason="none of the %d repositories could be read (%d request(s) failed)"
                   % (repos_scanned, len(REQUEST_FAILURES)),
            check="request", results={"repositories": repos_scanned})
    return _contract.report(
        tool="gh_secret_scanner",
        target=target,
        status="completed",
        summary=("%s: %d repositor%s read, %d secret(s) found, %d request(s) failed."
                 % (target, repos_scanned, "y" if repos_scanned == 1 else "ies",
                    len(findings), len(REQUEST_FAILURES))),
        findings=findings,
        results={"repositories": repos_scanned, "count": len(findings)},
        diagnostics=diagnostics,
        extra={"version": VERSION, "technologies": ["GitHub", "Python", "Regex"]},
    )


# -------------------- Self Test --------------------
def run_self_test() -> int:
    """Offline: feed the scanner canned GitHub responses.

    It used to call api.github.com for real, so it failed whenever the network or
    the rate limit did, and it asserted that a public repository had no secrets,
    which is not a property of the scanner.
    """
    global safe_request

    class FakeResponse:
        def __init__(self, payload=None, text="", status_code=200):
            self._payload = payload
            self.text = text
            self.status_code = status_code

        def json(self):
            return self._payload

        def raise_for_status(self):
            return None

    canned = {
        "/contents/.github/workflows": FakeResponse(
            payload=[{"name": "build.yml", "type": "file",
                      "download_url": "https://example.test/build.yml"}]),
        "https://example.test/build.yml": FakeResponse(
            text='env:\n  SLACK: xoxb-0123456789-abcdefghij\n'
                 '  api_key = "abcdefghij0123456789XYZ"\n'),
        "/contents/.env": FakeResponse(payload={"encoding": "base64",
                                                "content": "UEFTU1dPUkQ9aHVudGVyMg=="}),
    }

    def fake_request(method, url, headers, params=None):
        for needle, response in canned.items():
            if url.endswith(needle) or needle in url:
                return response
        return FakeResponse(payload=[], status_code=404)

    real = safe_request
    try:
        safe_request = fake_request
        del REQUEST_FAILURES[:]
        found = []
        workflows = fake_request("GET", "https://api.github.test/contents/.github/workflows",
                                 {}).json()
        for wf in workflows:
            found.extend(extract_secrets(
                fake_request("GET", wf["download_url"], {}).text))
    finally:
        safe_request = real

    # The fixture carries a Slack token and a generic api_key, which are the
    # patterns this scanner actually has.
    passed = len(found) >= 2
    report = _contract.report(
        tool="gh_secret_scanner",
        target="local fixtures",
        status="self-test passed" if passed else "self-test failed",
        summary="Self-test %s: %d secret(s) in the canned workflow file."
                % ("passed" if passed else "failed", len(found)),
        findings=as_findings([
            {"repo": "fixture/repo", "location": "workflow:build.yml",
             "type": item["type"], "snippet": item["snippet"]} for item in found]),
        results={"matched": len(found)},
        diagnostics=[] if passed else [{"check": "self_test",
                                        "message": "the canned token was not matched"}],
        error=None if passed else "the canned token was not matched",
        extra={"version": VERSION, "technologies": ["GitHub", "Python", "Regex"]},
    )
    print(json.dumps(report, indent=2))
    return 0 if passed else 1


# -------------------- CLI --------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="GitHub organization secret scanner")
    parser.add_argument("--org", help="GitHub organization name to scan")
    parser.add_argument("--repo", help="Specific repository to scan (owner/repo). Overrides --org.")
    parser.add_argument("--token", help="GitHub personal access token (required for private repos and higher rate limits)", required=False)
    parser.add_argument("--self-test", action="store_true", help="Run built‑in self test and exit")
    args = parser.parse_args()

    if args.self_test:
        exit_code = run_self_test()
        sys.exit(exit_code)

    token = args.token or ""
    if not token and not args.repo:
        sys.stderr.write("[!] A token is recommended for unauthenticated requests to avoid strict rate limits.\n")

    if args.repo:
        if "/" not in args.repo:
            sys.stderr.write("[!] --repo must be in the form owner/repo\n")
            sys.exit(1)
        owner, repo = args.repo.split("/", 1)
        result = scan_repository(owner, repo, token)
        print(json.dumps(_finish("%s/%s" % (owner, repo),
                                 result.get("findings", []), 1), indent=2))
    elif args.org:
        result = scan_organization(args.org, token)
        print(json.dumps(result, indent=2))
    else:
        _contract.emit(_contract.not_checked(
            tool="gh_secret_scanner", target=None,
            reason="either --org or --repo must be given", check="input"))

if __name__ == "__main__":
    main()
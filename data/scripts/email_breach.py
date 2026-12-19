# CATEGORY: OSINT - Email breach investigation tool
import sys
import argparse
import json
import hashlib
import time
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

TOOL_NAME = "EmailBreachOSINT"
VERSION = "1.0.0"
USER_AGENT = f"{TOOL_NAME}/{VERSION}"

def safe_request(url, headers=None, params=None):
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        time.sleep(0.5)
        resp.raise_for_status()
        return resp
    except requests.RequestException as e:
        return None

def check_hibp(email):
    """Check HaveIBeenPwned for breaches related to the email."""
    url = f"https://haveibeenpwned.com/api/v2/breachedaccount/{email}"
    headers = {"User-Agent": USER_AGENT}
    resp = safe_request(url, headers=headers)
    if resp and resp.status_code == 200:
        try:
            return resp.json()
        except ValueError:
            return []
    return []

def check_gravatar(email):
    """Check if a Gravatar image exists for the email."""
    email_clean = email.strip().lower()
    md5_hash = hashlib.md5(email_clean.encode('utf-8')).hexdigest()
    url = f"https://www.gravatar.com/avatar/{md5_hash}?d=404"
    resp = safe_request(url)
    return resp is not None and resp.status_code == 200

def check_emailrep(email):
    """Query emailrep.io for reputation data."""
    url = f"https://emailrep.io/{email}"
    headers = {"User-Agent": USER_AGENT}
    resp = safe_request(url, headers=headers)
    if resp and resp.status_code == 200:
        try:
            return resp.json()
        except ValueError:
            return {}
    return {}

def build_output(target, status, findings, results, diagnostics=None):
    print(json.dumps(_contract.report(
        tool=TOOL_NAME,
        target=target,
        status=status,
        findings=findings,
        results=results,
        diagnostics=diagnostics or [],
        extra={"version": VERSION},
    ), indent=2))

def perform_checks(email):
    findings = []
    results = {}
    diagnostics = []

    hibp_data = check_hibp(email)
    if hibp_data:
        findings.append("breach")
        results["breaches"] = hibp_data
    else:
        results["breaches"] = []

    gravatar_exists = check_gravatar(email)
    if gravatar_exists:
        findings.append("gravatar")
        results["gravatar"] = True
    else:
        results["gravatar"] = False

    emailrep_data = check_emailrep(email)
    if emailrep_data:
        findings.append("emailrep")
        results["emailrep"] = emailrep_data
    else:
        results["emailrep"] = {}

    # The findings used to be the words "breach", "gravatar" and "emailrep",
    # which say nothing and read as three info-level rows. A breach is the only
    # vulnerability here; Gravatar and emailrep are facts about the address and
    # belong in results.
    described = []
    breaches = results.get("breaches") or []
    if breaches:
        names = []
        for item in breaches:
            if isinstance(item, dict):
                names.append(str(item.get("Name") or item.get("Title") or item.get("name") or "unnamed"))
            else:
                names.append(str(item))
        shown, note = _contract.cap_list(names, 25)
        described.append(_contract.finding(
            title="Email address appears in %d known breach(es)" % len(breaches),
            severity="medium",
            kind="email_breach",
            detail="the address was found in breach data: %s%s"
                   % (", ".join(shown), ((" " + note) if note else "")),
            checked="queried the breach service for %s" % email,
            evidence_items=[_contract.evidence("response", "breaches",
                                               ", ".join(shown) + ((" " + note) if note else ""))],
            why_it_matters="The password from that breach is tried against other services, "
                           "and the address is already on a list.",
            remediation="Change the password anywhere it was reused, and turn on "
                        "two-factor authentication.",
        ))
    for name in ("gravatar", "emailrep"):
        if results.get(name):
            diagnostics.append({"check": name,
                                "message": "%s returned data for the address; recorded in "
                                           "results, not a vulnerability" % name})
    status = "completed"
    return status, described, results, diagnostics

def self_test():
    """Offline: the address goes through the same checks with the services stubbed."""
    global check_hibp, check_gravatar, check_emailrep
    real = (check_hibp, check_gravatar, check_emailrep)
    try:
        check_hibp = lambda email: [{"Name": "ExampleBreach"}]
        check_gravatar = lambda email: True
        check_emailrep = lambda email: {"reputation": "high"}
        status, findings, results, diagnostics = perform_checks("test@example.com")
    finally:
        check_hibp, check_gravatar, check_emailrep = real
    passed = len(findings) == 1 and findings[0]["severity"] == "medium"
    build_output("local fixtures",
                 "self-test passed" if passed else "self-test failed",
                 findings, {"matched": len(findings)},
                 diagnostics if not passed else [])
    return 0 if passed else 1

def main():
    parser = argparse.ArgumentParser(description="Email breach OSINT tool")
    parser.add_argument("email", nargs="?", help="Target email address")
    parser.add_argument("--self-test", action="store_true", help="Run self‑test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    if not args.email:
        _contract.emit(_contract.not_checked(
            tool=TOOL_NAME, target=None, reason="no email address was given",
            check="input"))

    status, findings, results, diagnostics = perform_checks(args.email)
    build_output(args.email, status, findings, results, diagnostics)

if __name__ == "__main__":
    main()
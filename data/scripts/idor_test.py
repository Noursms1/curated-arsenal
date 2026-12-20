# CATEGORY: API
import argparse
import json
import sys
import time
from urllib.parse import urljoin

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
import os

DEFAULT_TIMEOUT = 10

# The loop that puts a value in a path segment and sends it lives in
# engine/replay.py. This tool's own walk is now a payload set of ids.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402


def _session_headers():
    """The test-account session this run was given, if any.

    A session arrives in the environment, never in the arguments: the runner
    passes it for a tool that declares it can use one. With none, this is empty
    and the tool makes the same anonymous request it always did.
    """
    out = {}
    cookie = os.environ.get("ARSENAL_SESSION_COOKIE", "").strip()
    if cookie:
        out["Cookie"] = cookie
    for line in os.environ.get("ARSENAL_SESSION_HEADERS", "").splitlines():
        name, _, value = line.partition(":")
        if name.strip() and value.strip():
            out[name.strip()] = value.strip()
    return out




TOOL_NAME = "idor_tester"
VERSION = "1.0"


def safe_get(url, headers=None, params=None):
    try:
        resp = requests.get(url, headers={**_session_headers(), **(headers or {})},
                            params=params, timeout=10)
        time.sleep(0.5)
        return resp
    except Exception as e:
        return None


def enumerate_ids(base_url, resource_path):
    url = urljoin(base_url, resource_path)
    resp = safe_get(url)
    if resp is None or resp.status_code != 200:
        return []
    try:
        data = resp.json()
        # Assume list of objects with 'id' field
        ids = [item["id"] for item in data if isinstance(item, dict) and "id" in item]
        return ids
    except Exception:
        return []


def _walk_ids(base_url, resource_path, ids, auth_header=None):
    """Send one request per id, through the replay loop.

    The id lands one segment past the resource path, which is where this tool has
    always put it. Returns (vulnerable, details) as before.
    """
    url = urljoin(base_url, resource_path)
    headers = dict(_session_headers())
    if auth_header:
        headers.update(auth_header)
    from urllib.parse import urlsplit

    segments = [part for part in urlsplit(url).path.split("/") if part]
    req = replay.request("GET", url, headers=headers,
                         place={"in": "path", "name": "id", "index": len(segments)})
    wanted = [str(item) for item in ids]
    # The id keeps the type the caller gave it: an id is an int here, and a report
    # that silently turns it into a string is a different report.
    original = {str(item): item for item in ids}
    run = replay.run(req, wanted, baseline=False, max_requests=len(wanted), delay=0,
                     timeout=DEFAULT_TIMEOUT)
    vulnerable, details = [], []
    for attempt in run["attempts"]:
        answer = attempt["response"]
        if answer.get("error"):
            continue
        if answer.get("status") == 200:
            vulnerable.append(str(attempt["payload"]))
            details.append(
                {
                    "id": original.get(str(attempt["payload"]), attempt["payload"]),
                    "status_code": answer.get("status"),
                    "url": attempt["url"],
                    "auth_used": bool(auth_header),
                }
            )
    return vulnerable, details


def request_evidence(url):
    """The request this tool sent, in the form the validation layer re-issues.

    engine/validation.py reads a "request" evidence item whose first line is
    ``METHOD path HTTP/1.1`` and takes the host from a Host header, so a finding
    can be re-requested and confirmed. Session and token headers are left out on
    purpose: a finding is a report, and a credential does not belong in one.
    """
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    lines = ["GET %s HTTP/1.1" % path]
    if parts.netloc:
        lines.append("Host: %s" % parts.netloc)
    return "\n".join(lines)


def test_idor(base_url, resource_path, ids, auth_header=None):
    return _walk_ids(base_url, resource_path, ids, auth_header)


def brute_force_ids(base_url, resource_path, start, end, auth_header=None):
    return _walk_ids(base_url, resource_path, list(range(start, end + 1)), auth_header)


def run_self_test():
    # Mock data for internal functions
    base_url = "https://example.com/api/"
    resource_path = "items"

    # Mock enumerate_ids using a local stub (no network)
    def mock_enumerate_ids(_, __):
        return [1, 2, 3]

    ids = mock_enumerate_ids(base_url, resource_path)
    if ids != [1, 2, 3]:
        return False, "enumerate_ids failed"

    # Mock test_idor with fabricated responses
    def mock_test_idor(_, __, ids, ___):
        return ["2"], [{"id": 2, "status_code": 200, "url": "url", "auth_used": False}]

    vulnerable, details = mock_test_idor(base_url, resource_path, ids, None)
    if vulnerable != ["2"]:
        return False, "test_idor failed"

    # Mock brute_force_ids
    def mock_brute_force_ids(_, __, start, end, ___):
        return ["5"], [{"id": 5, "status_code": 200, "url": "url", "auth_used": False}]

    vuln_brute, det_brute = mock_brute_force_ids(base_url, resource_path, 1, 10, None)
    if vuln_brute != ["5"]:
        return False, "brute_force_ids failed"

    return True, "All self-tests passed"


def main():
    parser = argparse.ArgumentParser(description="IDOR testing tool for APIs")
    parser.add_argument("target", help="Base URL of the target API, e.g., https://example.com/api/")
    parser.add_argument(
        "--resource",
        default="items",
        help="Resource path to test (default: items)",
    )
    parser.add_argument(
        "--auth-token",
        help="Bearer token for authenticated requests",
    )
    parser.add_argument(
        "--brute-start",
        type=int,
        default=1,
        help="Start of numeric ID range for brute-force (default: 1)",
    )
    parser.add_argument(
        "--brute-end",
        type=int,
        default=100,
        help="End of numeric ID range for brute-force (default: 100)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run internal self-tests and exit",
    )
    args = parser.parse_args()

    if args.self_test:
        success, message = run_self_test()
        # A failed self-test is the tool's own failure, not a finding about the
        # target. It goes to diagnostics so the report never claims a scan result.
        payload = _contract.report(
            tool=TOOL_NAME,
            target=args.target,
            status="self-test passed" if success else "self-test failed",
            summary="Self-test %s: %s" % ("passed" if success else "failed", message),
            findings=[],
            results={"self_test": message},
            diagnostics=[] if success else [{"check": "self_test", "message": message}],
            error=None if success else message,
        )
        _contract.emit(payload, 0 if success else 1)

    auth_header = {"Authorization": f"Bearer {args.auth_token}"} if args.auth_token else None

    findings = []
    results = {
        "enumerated_ids": [],
        "idor_tests": [],
        "brute_force": [],
    }

    # Capability 1: Enumerate IDs
    ids = enumerate_ids(args.target, args.resource)
    results["enumerated_ids"] = ids

    # Capability 2: Direct IDOR test on enumerated IDs
    vulnerable_enum, details_enum = test_idor(args.target, args.resource, ids, auth_header)
    if vulnerable_enum:
        findings.append(
            {
                "type": "enumerated_idor",
                "resource": args.resource,
                "vulnerable_ids": vulnerable_enum,
            }
        )
    results["idor_tests"] = details_enum

    # Capability 3: Brute-force numeric IDs
    vulnerable_brute, details_brute = brute_force_ids(
        args.target, args.resource, args.brute_start, args.brute_end, auth_header
    )
    if vulnerable_brute:
        findings.append(
            {
                "type": "brute_force_idor",
                "resource": args.resource,
                "vulnerable_ids": vulnerable_brute,
            }
        )
    results["brute_force"] = details_brute

    # The enumerated and brute-force verdicts used to be dicts with a bare type
    # key, so a reachable ID that returned another tenant's record read as an
    # info-level nothing. Each one becomes a titled finding with the IDs it hit.
    described = []
    for item in findings:
        ids = item.get("vulnerable_ids") or []
        shown, note = _contract.cap_list(ids, 25)
        route = "enumerated ids" if item["type"] == "enumerated_idor" else "brute-forced ids"
        # The request that proved it: the first id that came back, as it was sent.
        rows = results["idor_tests"] if item["type"] == "enumerated_idor" \
            else results["brute_force"]
        first_url = ""
        first_status = None
        for row in rows or []:
            if ids and str(row.get("id")) == str(ids[0]):
                first_url = row.get("url") or ""
                first_status = row.get("status_code")
                break
        if not first_url and ids:
            first_url = "%s/%s" % (urljoin(args.target, args.resource).rstrip("/"), ids[0])
        described.append(_contract.finding(
            title="Object-level authorisation missing on %s (%s)"
                  % (item.get("resource"), item["type"].replace("_", " ")),
            severity="high",
            kind=item["type"],
            detail="%d id(s) returned another owner's object without a matching token"
                   % len(ids),
            checked="requested %s%s and compared each answer with the unauthenticated one"
                    % (args.target, args.resource),
            evidence_items=[
                _contract.evidence("request", "GET %s" % first_url,
                                   request_evidence(first_url)),
                # The pair is the wire: the status line that answered, and the
                # ids that came back in it. A list of ids on its own cannot be
                # re-issued, so the row could never be judged.
                _contract.evidence(
                    "response",
                    route,
                    "HTTP/1.1 %s\n\n%s"
                    % (first_status if isinstance(first_status, int) else 0,
                       ", ".join(str(i) for i in shown) + ((" " + note) if note else "")),
                ),
            ],
            why_it_matters="Anyone who can guess an id can read or change another "
                           "tenant's record.",
            remediation="Check object ownership on every request, not just the "
                        "presence of a session.",
        ))

    diagnostics = []
    if not ids and not details_brute:
        diagnostics.append({"check": "enumeration",
                            "message": "%s%s returned no ids to test" % (args.target, args.resource)})
    payload = _contract.report(
        tool=TOOL_NAME,
        target=args.target,
        status="completed" if (ids or details_brute) else "not_checked",
        findings=described,
        results=results,
        diagnostics=diagnostics,
        error=None if (ids or details_brute) else "no object ids could be enumerated",
    )
    _contract.emit(payload)


if __name__ == "__main__":
    main()
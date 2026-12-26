"""
CATEGORY: Security Tool - GraphQL Assessment

This tool performs three main capabilities against a target host:
1. GraphQL endpoint discovery (common paths probing).
2. GraphQL introspection query execution to retrieve the schema.
3. Basic IDOR testing on discovered mutations that accept an `id` argument.

The script prints a JSON report with the following keys:
{
    "tool": "<tool name>",
    "version": "<semantic version>",
    "target": "<target base URL>",
    "status": "<overall status>",
    "technologies": ["GraphQL"],
    "findings": [...],
    "results": {...}
}

Usage:
    python gql_assessor.py <target_url> [--self-test]

The `--self-test` flag runs a quick sanity check against a known public GraphQL endpoint.
"""

import argparse
import json
import re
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

# The path walk is the shared loop in engine/replay.py: one prepared POST per
# candidate endpoint, sent by the layer's runner.
BASE_DIR = _contract_os.path.dirname(_contract_os.path.dirname(
    _contract_os.path.dirname(_contract_os.path.abspath(__file__))))
if BASE_DIR not in _contract_sys.path:
    _contract_sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402
import os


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



TOOL_NAME = "gql_assessor"
VERSION = "1.0.0"
COMMON_PATHS = [
    "/graphql",
    "/api/graphql",
    "/graphql/",
    "/api/v1/graphql",
    "/v1/graphql",
    "/v2/graphql",
]

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      fields {
        name
        args {
          name
          type { kind name ofType { name kind } }
        }
        type { kind name ofType { name kind } }
      }
    }
  }
}
"""

IDOR_TEST_IDS = [1, 2, 9999]  # simple set of IDs to test
REQUEST_ERRORS = []


def _graphql_headers():
    return {**_session_headers(), "Content-Type": "application/json",
            "Accept": "application/json"}


def _fetch(req):
    """This tool's transport, in the shape the replay layer returns.

    A JSON POST whose HTTP error is kept as the error, which is what _request has
    always reported, so the layer is given this instead of its own plain send.
    """
    try:
        resp = requests.post(req.get("url") or "", data=req.get("body"),
                             headers=dict(req.get("headers") or {}), timeout=10)
        resp.raise_for_status()
    except Exception as exc:  # noqa: BLE001 - the tool records any failure
        return {"status": None, "length": 0, "body": "", "headers": {},
                "content_type": "", "location": "", "elapsed_ms": 0,
                "error": str(exc)}
    headers = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
    return {
        "status": resp.status_code,
        "length": len(resp.content or b""),
        "body": resp.text or "",
        "headers": headers,
        "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
        "location": headers.get("location") or "",
        "elapsed_ms": 0,
        "error": "",
    }


def _result(answer, url):
    """The answer as _request returns it, with a failure recorded the same way."""
    if answer.get("error"):
        REQUEST_ERRORS.append({"check": "request",
                               "message": "%s: %s" % (url, answer["error"])})
        return {"error": answer["error"]}
    try:
        return json.loads(answer.get("body") or "")
    except ValueError as exc:
        REQUEST_ERRORS.append({"check": "request", "message": "%s: %s" % (url, exc)})
        return {"error": str(exc)}



def _request_line(url: str) -> str:
    """The POST as it went out, in the shape a pair needs."""
    from urllib.parse import urlsplit
    parts = urlsplit(url or "")
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    return ("POST %s HTTP/1.1\nHost: %s\nContent-Type: application/json\n\n"
            % (path, parts.netloc))


LAST_EXCHANGE = {}


def _request(url, payload):
    """Send a POST request to a GraphQL endpoint with basic error handling."""
    headers = {**_session_headers(), "Content-Type": "application/json",
               "Accept": "application/json"}
    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=10)
        # Keep the exchange: a finding needs the request line and the status line,
        # and this is the only place either of them exists.
        LAST_EXCHANGE.clear()
        LAST_EXCHANGE.update({"url": url, "status": resp.status_code,
                              "body": (resp.text or "")[:2000]})
        time.sleep(0.5)  # polite delay
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        # A request that did not complete is recorded, not returned as an empty
        # answer: "no endpoints" and "the host did not answer" are different.
        REQUEST_ERRORS.append({"check": "request", "message": "%s: %s" % (url, e)})
        return {"error": str(e)}


REFUSAL_STATUSES = (401, 403, 429, 500, 502, 503, 504)
REFUSAL_MARKERS = ("just a moment", "attention required", "captcha",
                   "access denied", "request blocked", "cloudflare")


_CODE_IN_TEXT = re.compile(r"\b([45]\d\d)\b")


def _answer_kind(response):
    """One probe's answer, as (kind, status).

    Three outcomes, not two. A path that answered as itself was examined. A path
    that answered 403, 429 or a challenge page was refused: the target said no,
    which is a fact about the target and not a path that found nothing. A path
    that got no answer at all was not reached. The failure layer makes the same
    distinction; this makes it where the answer first arrives.
    """
    response = response or {}
    body = str(response.get("body") or "")
    error = str(response.get("error") or "")
    code = None
    try:
        if response.get("status") is not None:
            code = int(response.get("status"))
    except (TypeError, ValueError):
        code = None
    if code is None:
        match = _CODE_IN_TEXT.search(error) or _CODE_IN_TEXT.search(body)
        if match:
            code = int(match.group(1))
    if code in REFUSAL_STATUSES:
        return "refused", code
    if any(marker in body.lower() for marker in REFUSAL_MARKERS):
        return "refused", code
    if code is not None:
        return "examined", code
    return "unreached", None


def discover_endpoints(base_url):
    """Probe common GraphQL paths.

    Returns {"found", "probed", "answered"}. `answered` counts the probes that
    got an HTTP answer of any kind, which is what separates a check that ran and
    found no GraphQL endpoint from a check that could not run at all.
    """
    found = []
    answered = 0
    examined = 0
    refused = 0
    refused_status = []
    prepared = [dict(replay.request("POST", urljoin(base_url, path),
                                    headers=_graphql_headers(),
                                    body=json.dumps({"query": "{ __typename }"})),
                     label=urljoin(base_url, path))
                for path in COMMON_PATHS]
    walked = replay.run_requests(prepared, max_requests=len(prepared), delay=0.5,
                                 timeout=10, fetcher=_fetch)
    for attempt in walked["attempts"]:
        full_url = attempt.get("label") or ""
        kind, code = _answer_kind(attempt.get("response"))
        if kind == "refused":
            refused += 1
            if code not in refused_status:
                refused_status.append(code)
        elif kind == "examined":
            examined += 1
        if kind != "unreached":
            answered += 1
        response = attempt.get("response") or {}
        result = _result(response, full_url)
        if "data" in result and result["data"].get("__typename"):
            found.append(full_url)
    return {"found": found, "probed": len(prepared), "answered": answered,
            "examined": examined, "refused": refused,
            "refused_status": refused_status}


def run_introspection(endpoint):
    """Execute the standard introspection query, and return the schema it answered.

    A response carrying `data` is not an answer to this query. A server that
    answers the typename probe and refuses introspection answers with data that
    has no `__schema` in it, and reading that as a schema reported introspection
    as enabled - "the full schema was returned" - on a target that had just
    refused it. The schema is the answer; anything else is the refusal, and the
    report says so through its diagnostics instead of a finding.
    """
    payload = {"query": INTROSPECTION_QUERY}
    result = _request(endpoint, payload)
    data = result.get("data") if isinstance(result, dict) else None
    if isinstance(data, dict) and isinstance(data.get("__schema"), dict):
        return data
    return None


def extract_mutations(schema):
    """Return a list of mutation field definitions that have an `id` argument."""
    mutations = []
    mutation_type = schema.get("__schema", {}).get("mutationType")
    if not mutation_type:
        return mutations

    # Find the mutation type definition in the types list
    for t in schema["__schema"]["types"]:
        if t["name"] == mutation_type["name"]:
            for field in t.get("fields", []):
                for arg in field.get("args", []):
                    if arg["name"].lower() == "id":
                        mutations.append(field)
                        break
            break
    return mutations


def test_idor(endpoint, mutations):
    """Attempt to invoke each mutation with different IDs and compare responses."""
    findings = []
    for mut in mutations:
        mut_name = mut["name"]
        # Build a minimal mutation string with variable id
        mutation_str = f"mutation Test($id: ID!) {{ {mut_name}(id: $id) {{ __typename }} }}"
        previous_response = None
        vulnerable = False

        # Not the replay loop: this walk stops at the first id whose answer
        # differs from the one before it, so which requests are sent depends on
        # the answers. Batching them would send the ids the tool never sent.
        for test_id in IDOR_TEST_IDS:
            variables = {"id": str(test_id)}
            payload = {"query": mutation_str, "variables": variables}
            result = _request(endpoint, payload)

            if "errors" in result:
                # If the server returns an authorization error for some IDs but not others,
                # it may indicate IDOR. We'll just note the difference.
                pass

            response_snapshot = json.dumps(result, sort_keys=True)
            if previous_response and response_snapshot != previous_response:
                vulnerable = True
                findings.append(
                    {
                        "mutation": mut_name,
                        "ids_tested": IDOR_TEST_IDS,
                        "difference": "Responses differ between IDs",
                    }
                )
                break
            previous_response = response_snapshot

        if not vulnerable:
            findings.append(
                {
                    "mutation": mut_name,
                    "ids_tested": IDOR_TEST_IDS,
                    "difference": "No variation detected",
                }
            )
    return findings


def generate_report(target, endpoints, introspection, idor_findings,
                    probed=0, answered=0, examined=0, refused=0, refused_status=None):
    findings = []
    diagnostics = []

    # "No endpoint here" is the answer, not a check that could not complete, so it
    # is a result and never a diagnostic: a diagnostic is what keeps a run from
    # ever being counted as a negative result (engine/verdict.py). The refusal is
    # the other way round - a path the target would not let us look at is not an
    # examined path, and it is named with the status it answered.
    if refused:
        diagnostics.append({
            "check": "endpoint discovery",
            "message": "%d of %d path(s) were refused by the target (%s), so those paths "
                       "were not examined"
                       % (refused, probed,
                          ", ".join("HTTP %s" % s for s in (refused_status or ["unknown"]))),
        })
    if endpoints and not introspection:
        diagnostics.append({
            "check": "introspection",
            "message": "the endpoint answered but introspection returned no schema",
        })

    if introspection:
        types = introspection.get("__schema", {}).get("types") or []
        names, note = _contract.cap_list(
            [t.get("name") for t in types if t.get("name")], 40)
        findings.append(_contract.finding(
            title="GraphQL introspection is enabled",
            severity="medium",
            kind="graphql_introspection",
            detail="the full schema was returned to an unauthenticated introspection query",
            checked="posted the standard introspection query to %s" % endpoints[0],
            evidence_items=[
                _contract.evidence("request", "the introspection request",
                                   _request_line(LAST_EXCHANGE.get("url") or endpoints[0])),
                _contract.evidence("response", "the answer",
                                   "HTTP/1.1 %s\n\n%d type(s): %s %s"
                                   % (LAST_EXCHANGE.get("status") or 0,
                                      len(types), ", ".join(names), note)),
            ],
            why_it_matters="The schema is the map of every query and mutation, so an "
                           "attacker skips the guessing that would otherwise show up "
                           "in your logs.",
            remediation="Turn introspection off in production and keep it behind "
                        "authentication.",
        ))

    for item in idor_findings or []:
        if item.get("difference") != "Responses differ between IDs":
            continue
        # Only the differing responses are a finding. "No variation detected" used
        # to be a finding too, which is how a clean check read as an issue.
        findings.append(_contract.finding(
            title="GraphQL mutation %s answers differently per id" % item.get("mutation"),
            severity="high",
            kind="graphql_idor",
            detail="the same mutation returned different data for ids the caller does not own",
            checked="invoked %s with ids %s and compared the responses"
                    % (item.get("mutation"),
                       ", ".join(str(i) for i in item.get("ids_tested") or [])),
            evidence_items=[_contract.evidence(
                "response", "differing responses",
                "responses differed between the tested ids")],
            why_it_matters="Object-level authorisation is missing, so an id is enough to "
                           "reach another user's record.",
            remediation="Check ownership inside the resolver, not in the client.",
        ))

    if endpoints and not idor_findings:
        diagnostics.append({
            "check": "idor",
            "message": "no mutation taking an id argument was found, so IDOR was not tested",
        })

    # A probe that got an answer and found no GraphQL endpoint has run: the answer
    # is "none here", which is a result. Only a probe that reached nothing at all
    # could not check, and only then is the run not_checked.
    tested = bool(endpoints) or examined > 0
    # The schema is the biggest thing this tool prints. It goes in trimmed, with
    # a count, so the report stays readable.
    schema_text, schema_note = _contract.cap_text(json.dumps(introspection), 3000)
    return _contract.report(
        tool=TOOL_NAME,
        target=target,
        status=("partial" if (tested and refused) else
                "completed" if tested else "not_checked"),
        summary=("%s: %d endpoint(s) answered, introspection %s, %d finding(s)."
                 % (target, len(endpoints),
                    "was open" if introspection else "did not return a schema",
                    len(findings))
                 if endpoints else
                 ("%s: the check ran on %d path(s) and no GraphQL endpoint answered, so "
                  "there is nothing to test here." % (target, examined)
                  if examined else
                  ("Not checked: the target refused %d of %d path(s) (%s), so nothing was "
                   "examined." % (refused, probed,
                                  ", ".join("HTTP %s" % s for s in (refused_status or ["unknown"])))
                   if refused else
                   "Not checked: no probe reached %s, so no path was examined." % target))),
        findings=findings,
        results={
            "paths_probed": probed,
            "paths_answered": answered,
            "paths_examined": examined,
            "paths_refused": refused,
            "refused_status": refused_status or [],
            "endpoints": endpoints,
            "introspection_schema": schema_text,
            "introspection_note": schema_note,
            "type_count": len((introspection or {}).get("__schema", {}).get("types") or []),
            "idor_findings": idor_findings,
        },
        diagnostics=diagnostics,
        error=(None if tested else
               ("the target refused every probe" if refused else "no probe reached the target")),
        extra={"version": VERSION, "technologies": ["GraphQL"]},
    )


def self_test():
    """Offline: a local server that answers like a GraphQL endpoint with an open
    schema and a mutation that leaks across ids. The old test reached a public
    service."""
    import http.server
    import threading

    schema = {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": []},
            {"kind": "OBJECT", "name": "Mutation", "fields": [
                {"name": "updateUser", "args": [{"name": "id"}], "type": {"kind": "OBJECT",
                                                                          "name": "User"}}]},
        ],
    }}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8", "replace"))
            except ValueError:
                body = {}
            query = str(body.get("query") or "")
            if "__schema" in query:
                payload = {"data": schema}
            elif "mutation" in query:
                # Different data for different ids: that is the IDOR.
                user_id = (body.get("variables") or {}).get("id")
                payload = {"data": {"updateUser": {"__typename": "User", "id": user_id,
                                                   "email": "user%s@example.test" % user_id}}}
            else:
                payload = {"data": {"__typename": "Query"}}
            raw = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = "http://127.0.0.1:%d" % server.server_port
        del REQUEST_ERRORS[:]
        probe = discover_endpoints(target)
        endpoints = probe["found"]
        introspection = run_introspection(endpoints[0]) if endpoints else None
        mutations = extract_mutations(introspection) if introspection else []
        idor_findings = test_idor(endpoints[0], mutations) if mutations else []
        report = generate_report(target, endpoints, introspection, idor_findings,
                                 probed=probe["probed"], answered=probe["answered"],
                                 examined=probe["examined"], refused=probe["refused"],
                                 refused_status=probe["refused_status"])
    finally:
        server.shutdown()
        server.server_close()
    passed = bool(report["findings"])
    report["status"] = "self-test passed" if passed else "self-test failed"
    report["summary"] = ("Self-test %s: %d finding(s) against a local GraphQL fixture."
                         % ("passed" if passed else "failed", len(report["findings"])))
    print(json.dumps(report, indent=2))
    return passed


def main():
    parser = argparse.ArgumentParser(description="GraphQL endpoint finder and security tester")
    parser.add_argument("target", nargs="?", help="Base URL of the target (e.g., https://example.com)")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run a built‑in self‑test against a known public GraphQL service",
    )
    args = parser.parse_args()

    if args.self_test:
        sys.exit(0 if self_test() else 1)

    if not args.target:
        _contract.emit(_contract.not_checked(
            tool=TOOL_NAME, target=None, reason="no target URL was given", check="input"))

    target = args.target.rstrip("/")
    probe = discover_endpoints(target)
    endpoints = probe["found"]

    introspection = None
    idor_findings = []
    if endpoints:
        introspection = run_introspection(endpoints[0])
        if introspection:
            mutations = extract_mutations(introspection)
            if mutations:
                idor_findings = test_idor(endpoints[0], mutations)

    report = generate_report(target, endpoints, introspection, idor_findings,

                             probed=probe["probed"], answered=probe["answered"],
                             examined=probe["examined"], refused=probe["refused"],
                             refused_status=probe["refused_status"])
    _contract.emit(report)


if __name__ == "__main__":
    main()
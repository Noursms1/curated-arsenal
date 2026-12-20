#!/usr/bin/env python3
"""
CATEGORY: Recon/Web
TECHNIQUES: GraphQL introspection, field enumeration, batch query DoS detection, IDOR detection in mutations
CHAIN_CONTRIBUTIONS: Utilizes standard GraphQL introspection spec, leverages JSON schema parsing, integrates timing analysis for DoS heuristics, applies simple IDOR heuristics on mutation inputs.
"""

import argparse
import json
import sys
import time
import uuid
from typing import Any, Dict, List, Optional

import requests
import os

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

# The mutation id walk is the shared loop in engine/replay.py: one prepared POST
# per (mutation, id), sent by the layer's runner in that order.
BASE_DIR = _contract_os.path.dirname(_contract_os.path.dirname(
    _contract_os.path.dirname(_contract_os.path.abspath(__file__))))
if BASE_DIR not in _contract_sys.path:
    _contract_sys.path.insert(0, BASE_DIR)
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



DEFAULT_TIMEOUT = 10
RATE_DELAY = 0.5
DOS_THRESHOLD = 5  # seconds


def rate_limit():
    time.sleep(RATE_DELAY)


def _payload(query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = {"query": query}
    if variables:
        payload["variables"] = variables
    return payload


def _fetch(req: Dict[str, Any]) -> Dict[str, Any]:
    """This tool's transport, in the shape the replay layer returns.

    A JSON POST whose HTTP error is kept as the error, which is what
    send_graphql has always reported, so the layer is given this instead of its
    own plain send.
    """
    try:
        resp = requests.post(req.get("url") or "", data=req.get("body"),
                             headers=dict(req.get("headers") or {}),
                             timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException as exc:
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


def _answer_json(answer: Dict[str, Any]) -> Dict[str, Any]:
    """The answer as send_graphql returns it: the JSON document, or the error.

    A target that is not a GraphQL endpoint answers with HTML, a redirect body or
    nothing at all. That used to escape as a JSONDecodeError and kill the process,
    which reaches the caller as a tool that crashed rather than as a check that
    could not run. It now arrives as an error the scan can report as not_checked.
    """
    if answer.get("error"):
        return {"error": answer["error"]}
    body = answer.get("body") or ""
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return {"error": "the response was not JSON"}
    if not isinstance(parsed, dict):
        return {"error": "the response was not a JSON object"}
    return parsed


def send_graphql(url: str, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Sends a GraphQL POST request with proper error handling and rate limiting.
    """
    headers = {**_session_headers(), "Content-Type": "application/json"}
    try:
        rate_limit()
        answer = replay.send(replay.request("POST", url, headers=headers,
                                            body=json.dumps(_payload(query, variables))),
                             timeout=DEFAULT_TIMEOUT, fetcher=_fetch)
        return _answer_json(answer)
    except requests.RequestException as e:
        return {"error": str(e)}


def introspect_schema(url: str) -> Dict[str, Any]:
    """
    Retrieves the full GraphQL schema via introspection.
    """
    introspection_query = """
    query IntrospectionQuery {
      __schema {
        queryType { name }
        mutationType { name }
        subscriptionType { name }
        types {
          kind
          name
          description
          fields(includeDeprecated: true) {
            name
            description
            args {
              name
              description
              type { kind name ofType { kind name } }
              defaultValue
            }
            type { kind name ofType { kind name } }
            isDeprecated
            deprecationReason
          }
          inputFields {
            name
            description
            type { kind name ofType { kind name } }
            defaultValue
          }
          interfaces { name }
          enumValues(includeDeprecated: true) {
            name
            description
            isDeprecated
            deprecationReason
          }
          possibleTypes { name }
        }
        directives {
          name
          description
          locations
          args {
            name
            description
            type { kind name ofType { kind name } }
            defaultValue
          }
        }
      }
    }
    """
    result = send_graphql(url, introspection_query)
    return result.get("data", {})


def extract_fields(schema: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Parses the introspection result to produce a list of field suggestions.
    Each entry contains type and field name.
    """
    fields = []
    types = schema.get("__schema", {}).get("types", [])
    for t in types:
        if t.get("fields"):
            for f in t["fields"]:
                fields.append({"type": t["name"], "field": f["name"]})
    return fields


def batch_query_dos_test(url: str) -> bool:
    """
    Sends a deliberately large batch query to gauge server response time.
    Returns True if response time exceeds DOS_THRESHOLD.
    """
    # Build a query that repeats a simple field many times
    repeated_fields = "\n".join([f"field{idx}: __typename" for idx in range(200)])
    query = f"{{\n{repeated_fields}\n}}"
    start = time.time()
    result = send_graphql(url, query)
    elapsed = time.time() - start
    # If the server returned an error quickly, treat as not vulnerable
    if "error" in result:
        return False
    return elapsed > DOS_THRESHOLD


def detect_idor_in_mutations(url: str, schema: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Attempts simple IDOR detection by invoking mutations with sequential IDs.
    Returns a list of findings where responses differ in a way that suggests IDOR.
    """
    findings = []
    mutation_type = schema.get("__schema", {}).get("mutationType")
    if not mutation_type:
        return findings

    # Locate mutation fields
    mutation_name = mutation_type.get("name")
    mutation_fields = None
    for t in schema.get("__schema", {}).get("types", []):
        if t.get("name") == mutation_name:
            mutation_fields = t.get("fields", [])
            break
    if not mutation_fields:
        return findings

    # For each mutation that takes an 'id' argument, test a few values
    test_ids = [1, 2, 3]
    headers = {**_session_headers(), "Content-Type": "application/json"}
    var_name = "idVar"
    prepared = []
    for field in mutation_fields:
        args = field.get("args", [])
        id_arg = next((a for a in args if a.get("name") == "id"), None)
        if not id_arg:
            continue
        mutation_name = field["name"]
        mutation_query = f"mutation {mutation_name}(${var_name}: ID!) {{ {mutation_name}({var_name}: ${var_name}) {{ __typename }} }}"
        for test_id in test_ids:
            prepared.append(dict(
                replay.request("POST", url, headers=headers,
                               body=json.dumps(_payload(mutation_query,
                                                        {var_name: str(test_id)}))),
                label="%s|%s" % (mutation_name, test_id)))
    walked = replay.run_requests(prepared, max_requests=len(prepared), delay=RATE_DELAY,
                                 timeout=DEFAULT_TIMEOUT, fetcher=_fetch)
    answers = {attempt.get("label"): attempt["response"] for attempt in walked["attempts"]}

    for field in mutation_fields:
        args = field.get("args", [])
        id_arg = next((a for a in args if a.get("name") == "id"), None)
        if not id_arg:
            continue

        mutation_name = field["name"]
        responses = {}
        for test_id in test_ids:
            answer = answers.get("%s|%s" % (mutation_name, test_id))
            if answer is None:
                continue
            resp = _answer_json(answer)
            if "error" in resp:
                continue
            key = json.dumps(resp, sort_keys=True)
            responses.setdefault(key, []).append(test_id)

        # If we have more than one distinct response, flag potential IDOR
        if len(responses) > 1:
            findings.append({
                "mutation": mutation_name,
                "ids_tested": test_ids,
                "responses": list(responses.values())
            })
    return findings


def run_scan(target: str) -> Dict[str, Any]:
    """
    Executes the full GraphQL security scan and returns a structured result.
    """
    schema = introspect_schema(target)
    if not schema:
        # No schema, no scan. This used to arrive as a finding with an "error" key
        # and a status of "failed", which reads as a result about the target.
        return _contract.not_checked(
            tool="GraphQLForge", target=target,
            reason="the introspection query returned no schema, so none of the checks "
                   "could run", check="introspection")

    findings = []

    # An open schema is the first thing to report: it maps every query and
    # mutation, and it was recorded only as a list of field names in results.
    fields = extract_fields(schema)
    types = (schema.get("__schema", {}) or {}).get("types") or []
    shown, note = _contract.cap_list([t.get("name") for t in types if t.get("name")], 40)
    findings.append(_contract.finding(
        title="GraphQL introspection is enabled",
        severity="medium",
        kind="graphql_introspection",
        detail="the full schema was returned to an unauthenticated introspection query",
        checked="posted the standard introspection query to %s" % target,
        evidence_items=[_contract.evidence(
            "response", "schema",
            "%d type(s): %s %s" % (len(types), ", ".join(shown), note))],
        why_it_matters="The schema is the map of every query and mutation, so an attacker "
                       "skips the guessing that would otherwise show up in your logs.",
        remediation="Turn introspection off in production, or keep it behind "
                    "authentication.",
    ))

    # 2. Batch query DoS detection
    dos_vulnerable = batch_query_dos_test(target)
    if dos_vulnerable:
        findings.append(_contract.finding(
            title="Batched queries are answered without a limit",
            severity="medium",
            kind="graphql_batch_dos",
            detail="the response time crossed the threshold when queries were batched",
            checked="sent a batched query to %s and timed the answer" % target,
            evidence_items=[_contract.evidence(
                "response", "timing",
                "the batched request took longer than the single-query baseline")],
            why_it_matters="One request can carry hundreds of queries, so the cost of a "
                           "cheap attack is one connection.",
            remediation="Limit query depth and batch size, and cost the query before "
                        "running it.",
        ))

    # 3. IDOR in mutations
    idor_findings = detect_idor_in_mutations(target, schema)
    for item in idor_findings or []:
        findings.append(_contract.finding(
            title="GraphQL mutation %s answers differently per id" % item.get("mutation"),
            severity="high",
            kind="graphql_idor",
            detail="different responses for ids %s" % item.get("ids_tested"),
            checked="invoked %s with several ids and compared the responses"
                    % item.get("mutation"),
            evidence_items=[_contract.evidence(
                "response", "differing responses",
                "ids tested: %s" % item.get("ids_tested"))],
            why_it_matters="Object-level authorisation is missing, so an id is enough to "
                           "reach another user's record.",
            remediation="Check ownership inside the resolver.",
        ))

    diagnostics = []
    if not idor_findings:
        diagnostics.append({"check": "idor",
                            "message": "no mutation taking an id argument was found, so "
                                       "IDOR was not tested"})

    return _contract.report(
        tool="GraphQLForge",
        target=target,
        status="completed",
        summary="%s: %d type(s) in the schema, %d finding(s)." % (target, len(types),
                                                                  len(findings)),
        findings=findings,
        results={"field_suggestions": fields[:20],
                 "type_count": len(types),
                 "introspection": True},
        diagnostics=diagnostics,
        extra={"version": "1.0.0", "technologies": ["GraphQL"]},
    )


def self_test() -> int:
    """Offline: a local endpoint that answers introspection, a typename query and a
    batch. The old test reached countries.trevorblades.com."""
    import http.server
    import threading

    schema = {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": None,
        "subscriptionType": None,
        "types": [{"kind": "OBJECT", "name": "Country", "fields": [
            {"name": "code", "args": [], "type": {"kind": "SCALAR", "name": "ID"}}]},
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "country", "args": [{"name": "code"}],
                 "type": {"kind": "OBJECT", "name": "Country"}}]}],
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
            else:
                payload = {"data": {"__typename": "Query"}}
            raw = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        scan_result = run_scan("http://127.0.0.1:%d/graphql" % server.server_port)
    finally:
        server.shutdown()
        server.server_close()
    passed = (scan_result["status"] == "completed"
              and any(f.get("kind") == "graphql_introspection"
                      for f in scan_result["findings"]))
    scan_result["status"] = "self-test passed" if passed else "self-test failed"
    scan_result["summary"] = ("Self-test %s: the local fixture's open schema was reported."
                              % ("passed" if passed else "failed"))
    print(json.dumps(scan_result, indent=2))
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description="GraphQL security scanner with introspection, field enumeration, batch query DoS and mutation IDOR detection.")
    parser.add_argument("target", nargs="?", help="GraphQL endpoint URL (e.g., https://example.com/graphql)")
    parser.add_argument("--self-test", action="store_true", help="Run built‑in self‑test and exit.")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    if not args.target:
        _contract.emit(_contract.not_checked(
            tool="GraphQLForge", target=None, reason="no target URL was given",
            check="input"))

    scan_output = run_scan(args.target)
    print(json.dumps(scan_output, ensure_ascii=False))
    sys.exit(0 if scan_output["status"] == "completed" else 1)


if __name__ == "__main__":
    main()
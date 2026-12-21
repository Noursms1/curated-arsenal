#!/usr/bin/env python3
"""
CATEGORY: Web
TECHNIQUES: SQL Injection (Error-Based, Time-Based, Boolean)
CHAIN_CONTRIBUTIONS: sql, requests, json, argparse

What this tool can establish, and what it could not before:

  * **error-based**: the response carries a database error signature that the
    baseline did not carry. The first version fired on the word "sql" appearing
    anywhere in the page.
  * **time-based**: the response took longer than the baseline by more than the
    threshold, for a payload that asks the database to sleep. Unchanged in
    intent, now measured against the baseline it already had.
  * **boolean-based**: the payload changes the response *and a control string of
    the same length does not*. The first version fired whenever the response
    differed from the baseline at all, which is true of every page that echoes
    its parameters, so it reported SQL injection on any reflective page.

A request that never completed is a diagnostic. The first version dropped it on
the floor with `continue`, so a run whose every request failed reported "clean".
"""
import argparse
import json
import random
import sys
import time
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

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

# The loop that puts a payload in the parameter and sends it lives in
# engine/replay.py; the baseline, the control request and every verdict stay here.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402



def _request_line(url: str) -> str:
    """The request as it went out, in the shape a pair needs."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    return "GET %s HTTP/1.1\nHost: %s\n\n" % (path, parts.netloc)


MIN_DIFFERENCE = 0.02
MAX_DIFFERENCE = 0.5


def _normalise(text: str, url: str) -> str:
    """The page with everything that changes between two identical requests gone."""
    import re
    from urllib.parse import parse_qs, quote, urlsplit
    for group in (parse_qs(urlsplit(url or "").query) or {}).values():
        for value in group:
            if not value or len(value) < 4:
                continue
            once = quote(value, safe="")
            for form in (value, quote(value), once, quote(once, safe="")):
                if form:
                    text = text.replace(form, "<value>")
    text = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<t>", text)
    text = re.sub(r"\b[0-9a-fA-F]{16,}\b", "<t>", text)
    text = re.sub(r"\b\d{10,13}\b", "<t>", text)
    return re.sub(r"\s+", " ", text).strip()


# The comparison window. A real page is often megabytes - superhuman.com is 1.1 MB -
# and SequenceMatcher over the whole body cost more than 100 seconds of CPU on it,
# which is longer than any run budget. The tool then answered nothing on any large
# target: the noise floor alone outran the clock. The window keeps the metric (the
# share of the page that changed) on a bounded sample: the head and the tail, where
# a page's title, its frame, its forms and its scripts live. A change confined to the
# middle of a page bigger than the window reads as no change, which errs towards
# saying nothing rather than towards a finding.
DIFF_WINDOW = 64_000
DIFF_TAIL = 16_000


def _bounded(text: str) -> str:
    if len(text) <= DIFF_WINDOW + DIFF_TAIL:
        return text
    return text[:DIFF_WINDOW] + text[-DIFF_TAIL:]


def _difference(left: str, right: str) -> float:
    """How much two pages differ, from 0 (identical) to 1 (nothing in common)."""
    if left == right:
        return 0.0
    if not left or not right:
        return 1.0
    from difflib import SequenceMatcher
    return 1.0 - SequenceMatcher(None, _bounded(left), _bounded(right)).ratio()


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



TOOL_NAME = "SQLiScanner"
VERSION = "1.1.0"

DEFAULT_TIMEOUT = 10
RATE_LIMIT = 0.5  # seconds
TIME_THRESHOLD = 4.0  # seconds of extra delay that counts as a signal
MAX_EVIDENCE = 300

# Strings a database driver puts in an error page. The word "sql" alone is not
# one of them: a page that talks about SQL is not a page that failed a query.
SQL_ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "postgresql.*error",
    "pg_query(): query failed",
    "ora-00933",
    "ora-01756",
    "sqlite3.operationalerror",
    "sqlite error",
    "syntax error at or near",
    "unterminated string literal",
    "invalid query",
)

PAYLOADS = {
    "error": ["'", "''", "' AND 1=convert(int,(select @@version))--"],
    "time": ["' OR IF(1=1,SLEEP(5),0)--", "'; WAITFOR DELAY '0:0:5'--"],
    "boolean": ["' AND 1=1--", "' AND 1=0--"],
}


def _control(length):
    """A benign value of the same length, so a difference it also causes is noise."""
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    return "".join(random.choice(alphabet) for _ in range(max(length, 1)))


def looks_like_sql_error(text):
    """The first database error signature in the body, or an empty string."""
    lowered = (text or "").lower()
    for signature in SQL_ERROR_SIGNATURES:
        if signature in lowered:
            return signature
    return ""


class SQLiScanner:
    def __init__(self, target, headers=None, session=None):
        self.target = target.rstrip('/')
        self.headers = {**_session_headers(), **(headers or {"User-Agent": "SQLiScanner/1.1"})}
        self.session = session or requests.Session()
        self.session.headers.update(self.headers)
        self.diagnostics = []
        # A diagnostic is a note about a comparison; a failure is a request that
        # never completed. They were one list, so a boolean-floor note was reported
        # as a failed request.
        self.failures = []

    def _request(self, url, method="GET", data=None):
        """One request. A failure is returned, never silently skipped."""
        try:
            time.sleep(RATE_LIMIT)
            if method == "GET":
                return self.session.get(url, timeout=DEFAULT_TIMEOUT, verify=True), None
            return self.session.post(url, data=data, timeout=DEFAULT_TIMEOUT,
                                     verify=True), None
        except requests.RequestException as exc:
            return None, "%s: %s" % (type(exc).__name__, exc)

    def _parse_url(self, url):
        parsed = urlparse(url)
        return parsed, dict(parse_qsl(parsed.query))

    def _rebuild_url(self, parsed, query):
        return urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.params,
             urlencode(query, doseq=True), parsed.fragment)
        )

    _status = None

    def _elapsed(self, resp):
        return resp.elapsed.total_seconds() if resp is not None else None

    def detect(self):
        findings = []
        tried = []
        parsed, query = self._parse_url(self.target)
        if not query:
            return {
                "tool": TOOL_NAME, "version": VERSION, "target": self.target,
                "status": "not_checked",
                "summary": "Not checked: the URL has no query parameters to test.",
                "findings": [],
                "diagnostics": [{"check": "input",
                                 "message": "No query parameters to test."}],
                "results": {"tested_parameters": []},
            }

        baseline, baseline_error = self._request(self.target)
        if baseline is None:
            return {
                "tool": TOOL_NAME, "version": VERSION, "target": self.target,
                "status": "not_checked",
                "summary": "Not checked: the baseline request failed (%s)." % baseline_error,
                "findings": [],
                "diagnostics": [{"check": "baseline", "message": baseline_error}],
                "results": {"tested_parameters": list(query.keys())},
            }
        # The comparison sides have to be captured the same way. The payload answers come
        # back through the replay transport, which caps a body at replay.BODY_LIMIT; the
        # baseline came from this tool's own request, uncapped. A page larger than the cap
        # therefore differed from itself by the missing tail on every payload - a
        # documentation page of 27 KB was reported as a boolean SQL injection for that
        # reason alone, twice.
        baseline_text = (baseline.text or "")[:replay.BODY_LIMIT]
        baseline_len = len(baseline_text)
        # The page varies between two identical requests: a CSRF value, a nonce, a
        # timestamp. That variation is the floor, and a payload's difference has to
        # clear it before it means anything. One extra request buys the floor.
        second, _second_error = self._request(self.target)
        noise = 0.0
        if second is not None:
            noise = _difference(_normalise(baseline_text, self.target),
                                _normalise(second.text or "", self.target))
        baseline_time = self._elapsed(baseline) or 0.0
        baseline_signature = looks_like_sql_error(baseline_text)

        def fetch_for_replay(req):
            """This tool's transport, in the layer's response shape.

            The session follows redirects and carries the session headers the
            runner handed over; replay's own send does neither, and changing that
            would change which body the verdict reads.
            """
            began = time.monotonic()
            try:
                method = (req.get("method") or "GET").upper()
                if method == "GET":
                    resp = self.session.get(req.get("url") or "", timeout=DEFAULT_TIMEOUT,
                                            verify=True, allow_redirects=True)
                else:
                    resp = self.session.post(req.get("url") or "", data=req.get("body"),
                                             timeout=DEFAULT_TIMEOUT, verify=True,
                                             allow_redirects=True)
            except requests.RequestException as exc:
                return {"status": None, "length": 0, "body": "", "headers": {},
                        "content_type": "", "location": "",
                        "elapsed_ms": int((time.monotonic() - began) * 1000),
                        "error": "%s: %s" % (type(exc).__name__, exc)}
            headers = {str(k).lower(): str(v)
                       for k, v in (getattr(resp, "headers", None) or {}).items()}
            return {
                "status": getattr(resp, "status_code", 200),
                "length": len(getattr(resp, "content", b"") or b""),
                "body": (resp.text or "")[:replay.BODY_LIMIT],
                "headers": headers,
                "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
                "location": headers.get("location") or "",
                "elapsed_ms": int((time.monotonic() - began) * 1000),
                "error": "",
            }

        for param in list(query.keys()):
            original_value = query[param]
            for technique, payloads in PAYLOADS.items():
                # Append mode: the payload goes after the value that is already
                # there, which is the request this tool has always sent.
                run = replay.run(
                    replay.request("GET", self.target, headers=self.headers,
                                   place={"in": "query", "name": param, "mode": "append"}),
                    payloads,
                    baseline=False,
                    max_requests=len(payloads),
                    delay=RATE_LIMIT,
                    timeout=DEFAULT_TIMEOUT,
                    fetcher=fetch_for_replay,
                )
                for attempt in run["attempts"]:
                    payload = attempt["payload"]
                    test_url = attempt["url"]
                    answer = attempt["response"]
                    error = answer.get("error") or ""
                    if error:
                        self.diagnostics.append({
                            "check": "%s:%s" % (technique, param),
                            "message": "the request for %s failed: %s" % (param, error),
                        })
                        self.failures.append(error)
                        tried.append({"parameter": param, "technique": technique,
                                      "payload": payload, "result": "not_checked"})
                        continue
                    body = answer.get("body") or ""
                    self._status = answer.get("status") or answer.get("status_code")
                    verdict = "no_signal"

                    if technique == "error":
                        signature = looks_like_sql_error(body)
                        if signature and signature != baseline_signature:
                            verdict = "error_signature"
                            findings.append(self._finding(
                                param, "error-based", payload, test_url, body,
                                detail="the response carried a database error signature "
                                       "the baseline did not: %r" % signature,
                                excerpt=body[:MAX_EVIDENCE]))

                    elif technique == "time":
                        elapsed = (answer.get("elapsed_ms") or 0) / 1000.0
                        if elapsed - baseline_time > TIME_THRESHOLD:
                            verdict = "delayed"
                            findings.append(self._finding(
                                param, "time-based", payload, test_url, body,
                                detail=("the response took %.1fs against a baseline of %.1fs"
                                        % (elapsed, baseline_time)),
                                excerpt="elapsed %.1fs" % elapsed))

                    elif technique == "boolean":
                        # Two things must be true before a difference is a signal.
                        # The payload's page must differ from the baseline by more
                        # than two identical requests differ from each other, and the
                        # true and false conditions must differ from each other by
                        # more than that same floor. A page that varies per request
                        # fails the first; a payload the app merely echoes fails the
                        # second.
                        seen = _normalise(body, test_url)
                        base = _normalise(baseline_text, self.target)
                        moved = _difference(seen, base)
                        sibling = [p for p in payloads if p != payload]
                        sibling_body = None
                        if sibling:
                            sib_url = self._rebuild_url(
                                parsed, dict(query, **{param: original_value + sibling[0]}))
                            sib_resp, _sib_err = self._request(sib_url)
                            if sib_resp is not None:
                                sibling_body = _normalise(sib_resp.text or "", sib_url)
                        separated = (_difference(seen, sibling_body)
                                     if sibling_body is not None else 0.0)
                        floor = max(noise * 2.0, MIN_DIFFERENCE)
                        # And the change has to be local. A boolean inference shows
                        # as a row missing or a message changed inside an otherwise
                        # identical page; a difference this large means the two
                        # payloads landed on different documents entirely - a
                        # redirect, a block page, an error - which is not a database
                        # answering.
                        differs = (floor < moved < MAX_DIFFERENCE
                                   and floor < separated < MAX_DIFFERENCE)
                        self.diagnostics.append({
                            "check": "boolean-floor:%s" % param,
                            "message": ("%r moved the page %.3f, the true/false pair %.3f, "
                                        "two identical requests differ %.3f (floor %.3f)"
                                        % (payload, moved, separated, noise, floor)),
                        })
                        if differs:
                            # The control: the same parameter, a benign value of the
                            # same length. If the control also changes the response,
                            # the difference is the reflection, not the payload.
                            query[param] = original_value + _control(len(payload))
                            control_url = self._rebuild_url(parsed, query)
                            control, control_error = self._request(control_url)
                            query[param] = original_value + payload
                            control_differs = (
                                control is None
                                or len(control.text or "") != baseline_len
                                or (control.text or "") != baseline_text
                            )
                            if control is None:
                                self.diagnostics.append({
                                    "check": "boolean-control:%s" % param,
                                    "message": "the control request failed (%s), so a "
                                               "difference cannot be attributed to the "
                                               "payload" % control_error,
                                })
                                verdict = "not_checked"
                            elif not control_differs:
                                verdict = "boolean_signal"
                                findings.append(self._finding(
                                    param, "boolean-based", payload, test_url, body,
                                    detail=("the payload changed the response where a "
                                            "control string of the same length did not"),
                                    excerpt=body[:MAX_EVIDENCE]))
                            else:
                                verdict = "reflection_only"

                    tried.append({"parameter": param, "technique": technique,
                                  "payload": payload, "result": verdict})
                    query[param] = original_value  # restore

        completed = sum(1 for item in tried if item["result"] != "not_checked")
        status = "completed" if completed else "not_checked"
        report = {
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": self.target,
            "status": status,
            "summary": self._summary(findings, tried, completed),
            "findings": findings,
            "diagnostics": self.diagnostics,
            "results": {"tested_parameters": list(query.keys()),
                        "comparison_window": DIFF_WINDOW + DIFF_TAIL,
                        "failures": len(self.failures),
                        "requests": tried,
                        "counts": {"requests": len(tried), "completed": completed,
                                   "findings": len(findings)}},
        }
        if status == "not_checked":
            report["error"] = (self.diagnostics[0]["message"] if self.diagnostics
                               else "no request completed")
        return report

    def _finding(self, param, technique, payload, url, body, detail, excerpt):
        return {
            "title": "SQL injection (%s) in parameter '%s'" % (technique, param),
            "severity": "high",
            "confidence": "firm" if technique != "boolean-based" else "tentative",
            "kind": "sql_injection",
            "detail": "%s: parameter %s" % (technique, param),
            "checked": ("sent %r in parameter %s and compared the response with the "
                        "baseline" % (payload, param)),
            # The pair is the wire: the request line as it went out and the status
            # line that answered, with the deciding bytes in the body. A sentence
            # ("parameter q = ...") cannot be re-issued, so the row could not be
            # judged.
            "evidence": [
                {"kind": "request", "label": "the payload request",
                 "excerpt": _request_line(url)},
                {"kind": "response", "label": "the answer",
                 "excerpt": "HTTP/1.1 %s\n\n%s"
                            % (self._status or 0, excerpt)},
            ],
            "why_it_matters": ("The parameter reaches a query: the response changes with the "
                               "payload in a way the baseline and a control value do not."),
            "remediation": ("Use a parameterised query. An escaping layer alone leaves the "
                            "same class of bug reachable."),
        }

    def _summary(self, findings, tried, completed):
        if not completed:
            return ("Not checked: none of the %d request(s) completed (%d failed), so no "
                    "parameter was tested." % (len(tried), len(self.failures)))
        if findings:
            return ("%d injection signal(s) across %d request(s) on %s; %d request(s) "
                    "completed, %d failed."
                    % (len(findings), len(tried), self.target, completed,
                       len(self.failures)))
        return ("%d request(s) on %s completed and none produced a signal; %d failed and are "
                "named below." % (completed, self.target, len(self.failures)))

    def run(self):
        report = self.detect()
        _contract.add_requests_sent(report)
        print(json.dumps(report, indent=2))


def self_test():
    """Exercise the three detectors against canned responses. Contacts nothing."""
    class _Resp:
        def __init__(self, text, elapsed=0.1):
            self.text = text
            self.elapsed = type("E", (), {"total_seconds": lambda self: elapsed})()

    class _Session:
        """A session whose answer is decided by the URL, so no queue can run dry."""
        headers = {}

        def __init__(self, handler):
            self.handler = handler

        def get(self, url, **kwargs):
            return self.handler(url)

        def post(self, url, **kwargs):
            return self.handler(url)

    target = "http://target.local/x?q=1"

    # 1. error-based: a signature the baseline did not carry.
    def error_handler(url):
        if url == target:
            return _Resp("welcome")
        return _Resp("You have an error in your SQL syntax near '1'")

    report = SQLiScanner(target, session=_Session(error_handler)).detect()
    assert any("error-based" in f["title"] for f in report["findings"]), report

    # 2. a page that echoes the parameter must not read as SQL injection: the
    #    control value changes the page just as the payload does.
    def reflective_handler(url):
        return _Resp("results for %s" % url.split("q=")[-1])

    report = SQLiScanner(target, session=_Session(reflective_handler)).detect()
    assert report["findings"] == [], report["findings"]

    # 3. a difference the payload causes and the control does not is a signal.
    #    The true and false payloads must return *different* pages: the boolean
    #    check compares the pair as well as the baseline, and a handler that answers
    #    both with the same page cannot produce the signal this case asserts. That
    #    is what the handler used to do, and nothing ran this self-test, so the tool
    #    carried a control that could not fail its own case.
    def boolean_handler(url):
        tail = url.split("q=")[-1]
        if "1%3D1" in tail or "1=1" in tail:
            return _Resp("page row")
        return _Resp("page")

    report = SQLiScanner(target, session=_Session(boolean_handler)).detect()
    assert any("boolean-based" in f["title"] for f in report["findings"]), report

    print(json.dumps({
        "tool": TOOL_NAME, "version": VERSION, "target": None,
        "status": "self-test",
        "summary": "Self-test passed: error signature detected, a reflective page is not "
                   "SQL injection, a payload-only difference is reported.",
        "findings": [], "diagnostics": [],
        "results": {"checks": ["error signature", "reflection rejected",
                               "boolean signal"]},
    }, indent=2))
    print("Self-test passed: offline, no request was made.", file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="SQLiScanner - error-based, time-based and boolean-based SQL injection.")
    parser.add_argument("target", nargs="?", help="Target URL (including query parameters).")
    parser.add_argument("--self-test", action="store_true", help="Run an offline self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())
    if not args.target:
        parser.error("the following arguments are required: target")

    SQLiScanner(args.target).run()


if __name__ == "__main__":
    main()

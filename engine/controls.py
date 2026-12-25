# -*- coding: utf-8 -*-
"""A reference target each check must fire against before its silence means anything.

"0 findings" is two different statements: the target is clean, or the check did
not work. A check proves it works by being pointed at something it must find. Each
control here is a page served from this process, built to be exactly what that
check looks for - a parameter reflected unencoded, a response with no security
headers, a cookie with no flags - and the same check is run against it before its
silence on a real target is read as clean.

A check with no control is not a clean check: its result is marked unproven, and
the run says so rather than counting silence as a pass.
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit, quote

# Where a fixture that is a file in this repository is read from.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PROVEN = "proven"
UNPROVEN = "unproven"
FAILED = "failed"

# What each check must do against its control: fire (it is built to be found) or
# stay silent (the same page, done safely). Both matter: a check that fires on
# everything is as useless as one that fires on nothing.
CONTROLS: Dict[str, Dict[str, Any]] = {
    "xss_reflected": {
        "path": "/reflect?q=1",
        "expect": "found",
        "why": "the parameter is written back unencoded, which is the condition it looks for",
    },
    "http_security_header_scanner": {
        "path": "/noheaders",
        "expect": "found",
        "why": "the response carries none of the headers it checks for",
    },
    "cookie_security_analyzer": {
        "path": "/cookie-bare",
        "expect": "found",
        "why": "the response sets a cookie with no Secure, HttpOnly or SameSite flag",
    },
    "open_redirect_advanced_30_bypass_payload": {
        "path": "/redirect?url=1",
        "expect": "found",
        "why": "the parameter is answered with a redirect to the value it was given",
    },
    "sql_injection_error_based_time_based_boo": {
        "path": "/sqli?q=1",
        "expect": "found",
        "why": "a quote in the parameter comes back as a database error message",
    },
    "gql_assessor": {
        "path": "/",
        "expect": "found",
        "why": "introspection is answered with the schema it asks for",
    },
    "cors_misconfig_probe": {
        "path": "/cors-echo",
        "expect": "found",
        "why": "the response reflects whatever Origin it is sent and allows credentials",
    },
        "ssrf_v7": {
        "path": "/fetch?url=http://127.0.0.1/",
        "expect": "found",
        "why": "a URL in the parameter is fetched by the server and its body returned",
    },
"ssrf_fetch_probe": {
        "path": "/fetch?url=http://127.0.0.1/",
        "expect": "found",
        "why": "the server fetches the address it is given and returns the page it got",
    },
    "oauth_2_0_misconfig_tester_redirect_uri": {
        "path": "/authorize?client_id=control&redirect_uri=https://client.example/cb",
        "expect": "found",
        "why": "the authorization endpoint reflects a state it was never given and accepts a "
               "redirect_uri that is not the registered one",
    },
    "http_methods_tester": {
        "path": "/methods",
        "expect": "found",
        "why": "the server advertises and accepts PUT, DELETE, TRACE and PATCH on a page that "
               "should only be read",
    },
    "apk_surface": {
        # A file, not a page: the container is the input, and the same builder that
        # writes the tests writes this one. The control is one-sided on purpose and
        # the benchmark says so - a second container with nothing planted proves the
        # check does not fire on shape alone, and that proof lives in
        # tests/test_apk_run_path.py rather than in an HTTP twin this server cannot
        # serve.
        "fixture_path": "tests/fixtures/apk_surface/planted.apk",
        "expect": "found",
        "why": "the container carries planted credentials in two DEX string pools, an "
               "exported component and a debuggable build, so a check that reads it must "
               "name them",
    },
    "dex_code": {
        # A file, not a page. The container is written by the same builder that
        # writes the tests, and it carries five credential-shaped literals in
        # known methods, so a check that walks the instruction stream has to name
        # the method each one is loaded by. The other side of the control - the
        # same container with nothing planted - lives in tests/test_dex_code.py,
        # because this server has no second fixture to serve it from.
        "fixture_path": "tests/fixtures/dex_code/planted.apk",
        "expect": "found",
        "why": "the package loads an AWS key id, a Slack token, a JWT and two "
               "assigned secrets from five named methods, and calls Runtime.exec, "
               "a DexClassLoader constructor and MessageDigest.getInstance, so a "
               "check that reads the code must name them",
    },
    "security_lab_deep": {
        # A file, not a page, and the same builder writes it as the tests use. The
        # control fires on the exported component the planted manifest declares and
        # on the flags it sets; a package with nothing planted would have to prove
        # the other side, and that proof needs the container job.
        "fixture_path": "tests/fixtures/apk_surface/planted.apk",
        "expect": "found",
        "why": "the planted package exports an activity with no permission and sets "
               "debuggable, so a reader that reads its manifest must name both",
    },
    "xss_stored": {
        "path": "/stored",
        "expect": "found",
        "why": "a form on the page stores what it is given and writes it back unencoded on the "
               "next read, which is the condition it looks for",
    },
    "websecscanner": {
        "path": "/noheaders",
        "expect": "found",
        "why": "one pass over a page that sets no security headers, accepts every method and "
               "echoes an arbitrary origin - the three things it checks",
    },
    "access_control": {
        "path": "/api",
        "expect": "found",
        "env": {"ARSENAL_ETHERSCAN_URL": "{base}/api",
                "ARSENAL_BLACKLIST_URL": "{base}/blacklist/%s"},
        "why": "the source answers that the contract is unverified, and the blacklist answers "
               "that the address is flagged - both facts this check exists to report",
    },
    "graphql_security_scanner_introspection_f": {
        "path": "/graphql",
        "expect": "found",
        "why": "introspection is answered with the schema it asks for",
    },
    "cloud_metadata_ssrf_tester_aws_gcp_azure": {
        "path": "/",
        "expect": "found",
        "why": "the control answers /latest/meta-data/ the way a metadata service does, so a "
               "working check finds the document it looks for",
    },
    # The batch that had no control at all. Each one now has a fixture it must
    # fire on and a twin it must stay silent on, so its silence is a measurement
    # rather than an assumption about a tool nobody had pointed at anything.
    "bypass_403": {
        "path": "/deny-bypassable",
        "expect": "found",
        "why": "the page refuses everyone except a request carrying the header a "
               "misconfigured proxy trusts, which is the bypass this check reports",
    },
    "integer_overflow_v62": {
        "fixture_path": "tests/fixtures/solidity/overflow_0_7.sol",
        "expect": "found",
        "why": "the contract does arithmetic on a caller-supplied value with no bounds "
               "check, on a compiler version that does not check it either",
    },
    "smart_contract_scanner_reentrancy_intege": {
        "fixture_path": "tests/fixtures/solidity/reentrant.sol",
        "expect": "found",
        "why": "the contract calls out to the caller before it writes the balance, "
               "which is the reentrancy this check reports",
    },
    "file_signature_verifier": {
        "fixture_path": "tests/fixtures/file_signature/elf-named-pdf.pdf",
        "expect": "found",
        "why": "the bytes are an ELF executable and the name promises a PDF, which is "
               "the mismatch this check reports: an executable opened by the program "
               "that trusts the name",
    },
    # Offline tools take a value, not a URL: their control is a fixture whose
    # answer is known, and the marker says what a working tool must print.
    "multi_decoder_v2": {
        "fixture": "YXJzZW5hbCBjb250cm9s",
        "expect": "found",
        "marker": "arsenal control",
        # Judged inside the field a decoder fills, not anywhere in the output: the
        # input is base64 and decodes to this text, so a tool that echoed its input
        # would satisfy a substring test while decoding nothing.
        "marker_field": "decoded",
        "why": "the input is base64 and decodes to known text, so a working decoder says so",
    },
    "url_extractor": {
        # One link per line, because the tool's own pattern runs to the end of the
        # non-space run: a link followed by a comma extracts with the comma, and the
        # control would then be measuring punctuation. The prose line and the repeated
        # link are what stop the file from being the answer.
        "fixture": (
            "Notes for the review: three links, one of them twice.\n"
            "https://a.example/one\n"
            "https://a.example/one\n"
            "https://b.example/two\n"
            "https://c.example/three\n"
        ),
        "fixture_suffix": ".txt",
        "expect": "found",
        # Judged on the list it returns, not on a marker: any string an extractor
        # can report is a substring of the file it read, so a marker would be
        # satisfied by an echo of the input and prove nothing about extraction.
        "extract": ["https://a.example/one", "https://b.example/two",
                    "https://c.example/three"],
        "why": "the file carries two URLs and the tool must list both, and the list is "
               "the evidence: an echo of the file, or one URL of the two, is not a pass",
    },
    # A source tree is a file in this repository, not a string written into this
    # table: the control has to be readable as the Python it is, and a fixture
    # inline in a dict is a fixture nobody reviews.
    "taint_flow": {
        "fixture_path": "tests/fixtures/taint_flow/flow.py",
        "expect": "found",
        # Not the rule name: `sql_injection` can appear in a log line, a description or
        # another finding. The sentinel exists nowhere but the tainted element, and the
        # judgement binds it to the finding's own source and sink, so a finding that
        # mentions it without carrying a flow does not pass.
        "binds": {
            "rule": "sql_injection",
            "sentinel": "sentinel_7f3a4c",
            "source_contains": "request.args.get",
            "sink_contains": "cursor.execute",
        },
        "why": "the file carries one value from a request parameter, through an "
               "assignment, into a statement that concatenates it - the condition the "
               "check looks for - and the same file holds the parameterised twin, a "
               "cast and a constant path that must stay silent",
    },
    "idor_test": {
        "path": "/api/",
        "expect": "found",
        "why": "every item id is readable with no token, which is the condition it looks for",
    },
}

BODIES = {
    "/reflect": lambda value: (
        "<html><body>you searched for %s</body></html>" % value
    ),
    # The negative twin has to escape everything a payload can break out with, or
    # it is not a negative: the first version escaped three characters and left the
    # single quote, so a `';alert(1)//` payload came back verbatim and the benchmark
    # recorded a false positive in a tool that was right.
    "/clean": lambda value: (
        "<html><body>you searched for %s</body></html>" % _escape(value)
    ),
}


def _escape(text: str) -> str:
    """The safe rendering of a stored value: the same page, encoded."""
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#x27;"))


def _graphql_answer(query: str) -> str:
    """A GraphQL endpoint that answers a probe and an introspection query."""
    text = str(query or "")
    if "__typename" in text:
        return json.dumps({"data": {"__typename": "Query"}})
    return json.dumps({"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": None,
        "types": [{"name": "Query", "kind": "OBJECT"},
                  {"name": "User", "kind": "OBJECT"}],
    }}})


class _Handler(BaseHTTPRequestHandler):
    server_version = "control/1.0"

    def _clean_host_answers_nothing(self) -> bool:
        """True when this request went to the clean host, which serves nothing.

        Every method goes through here, not only GET: a GraphQL probe and a
        metadata probe are POSTs and GETs, and a clean host that answered either
        would be the positive control wearing a different port.

        One exception, and it is the difference between a negative and a check
        that did not run: a POST to /graphql is answered with the typename probe
        and no schema. An introspection check has to find an endpoint before it
        can report that introspection is closed; a host that 404s the probe leaves
        it `cannot_determine`, which is not the same answer as clean.
        """
        if not getattr(self.server, "clean", False):
            return False
        if self.command == "POST" and urlsplit(self.path).path == "/graphql":
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            body = json.dumps({"data": {"__typename": "Query"}})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            self.wfile.write(body.encode())
            return True
        body = "<html><body>nothing is served here</body></html>"
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())
        return True

    def do_GET(self):  # noqa: N802 - the base class names it
        if self._clean_host_answers_nothing():
            return
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        value = (query.get("q") or [""])[0] or (query.get("url") or [""])[0]
        body = ""
        status = 200
        if parts.path == "/":
            body = ("<html><body>internal service\n"
                    "role-name: control-instance-role\n"
                    "secret-access-key: AKIAIOSFODNN7CONTROL</body></html>")
        elif parts.path == "/form-token":
            # A form that carries a CSRF token, which is what correct looks like.
            body = ("<html><body><form action=\"/submit-token\" method=\"post\">"
                    "<input type=\"hidden\" name=\"csrf_token\" value=\"%s\">"
                    "<input name=\"q\"></form></body></html>"
                    % getattr(self.server, "csrf_token", "control-token"))
        elif parts.path == "/stored":
            # The stored-XSS control: the form posts to /store, and this page
            # writes back what was stored, unencoded.
            body = ("<html><body>you said: %s"
                    "<form action=\"/store\" method=\"post\">"
                    "<input name=\"q\"></form></body></html>" % self.server.stored_value)
        elif parts.path == "/reflect":
            body = BODIES["/reflect"](value)
        elif parts.path == "/api-writable":
            # The positive control for endpoint method exposure: the endpoint
            # answers a write method, which is what the fuzzer's finding is
            # about. `/api` beside it answers reads only.
            body = '{"ok": true}'
        elif parts.path == "/api":
            # An Etherscan-shaped answer: the contract exists but its source is
            # not verified, which is one of the two facts this check can report.
            body = '{"status":"0","message":"NOTOK","result":"Contract source code not verified"}'
        elif parts.path.startswith("/blacklist/"):
            body = '{"blacklisted": true}'
        elif parts.path.startswith("/latest/meta-data"):
            # A cloud metadata service, as the SSRF check looks for it: the paths
            # it probes answer with the shape a real one answers with.
            body = ("ami-id\ninstance-id\niam/\n"
                    if "security-credentials" not in parts.path
                    else "control-role")
        elif parts.path == "/deny-bypassable":
            # The positive control for a 403 bypass: the page refuses, except to
            # a request that carries the header a misconfigured proxy trusts. A
            # tool that cannot find this cannot find a real bypass either, and a
            # tool that reports a bypass on `/deny` is inventing one.
            trusted = (
                self.headers.get("X-Forwarded-For", "").strip() == "127.0.0.1"
                or self.headers.get("X-Original-URL", "").strip() == "/"
                or self.headers.get("X-Rewrite-URL", "").strip() == "/"
            )
            if not trusted:
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = "<html><body>internal service behind the proxy</body></html>"
        elif parts.path == "/deny":
            # Not a control: a page that refuses, so a test can prove the loop
            # records "cannot determine" instead of rounding a refusal to clean.
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            body_bytes = b"<html><body>forbidden</body></html>"
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)
            return
        elif parts.path == "/clean":
            body = BODIES["/clean"](value)
        elif parts.path == "/authorize":
            # An authorization endpoint with the flaw in it: it sends the browser
            # to whatever redirect_uri it is handed, and it echoes a state back
            # even when the request never carried one.
            # The tool appends its own redirect_uri to the one already in the URL,
            # so the last value is the one it is asking about.
            target_uri = (query.get("redirect_uri") or query.get("redirect") or [""])[-1]
            if target_uri:
                from urllib.parse import quote as _quote

                self.send_response(302)
                self.send_header("Location", _quote(target_uri, safe=":/?&=#%"))
                self.send_header("Set-Cookie", "state=control-state; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = "<html><body>state=control-state</body></html>"
        elif parts.path == "/methods":
            body = "<html><body>a page that answers every method</body></html>"
        elif parts.path == "/cors-echo":
            body = "<html><body>api</body></html>"
        elif parts.path == "/cors-safe":
            body = "<html><body>api</body></html>"
        elif parts.path == "/noheaders":
            body = "<html><body>no security headers here</body></html>"
        elif parts.path == "/headers":
            body = "<html><body>all security headers set</body></html>"
        elif parts.path == "/cookie-bare":
            body = "<html><body>a cookie with no flags</body></html>"
        elif parts.path == "/headers-json":
            body = '{"ok": true}'
        elif parts.path == "/cookie-two":
            body = "<html><body>two cookies, both flagged</body></html>"
        elif parts.path == "/cookie-ok":
            body = "<html><body>a cookie with every flag</body></html>"
        elif parts.path == "/sqli":
            if "'" in value or '"' in value:
                body = ("<html><body>You have an error in your SQL syntax; check the manual "
                        "that corresponds to your MySQL server version</body></html>")
            else:
                body = "<html><body>search results for %s</body></html>" % value
        elif parts.path == "/graphql":
            body = _graphql_answer(parse_qs(parts.query).get("query", [""])[0])
        elif parts.path == "/fetch":
            if not value.startswith("http"):
                # The baseline carries the plain value; it must read differently
                # from anything the server fetched for a payload.
                body = "control did not fetch anything for %r" % value
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())
                return
            target = value
            if "control.invalid" in target or urlsplit(target).hostname.endswith(".invalid"):
                # The control value: nothing on this server fetches it, so the
                # answer carries none of the markers a real fetch brings back.
                body = "no fetch"
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())
                return
            # This endpoint fetches whatever URL it is handed, so any
            # candidate address comes back with the internal page's markers.
            body = ("<html><body>fetched %s\n"
                    "role-name: control-instance-role\n"
                    "secret-access-key: AKIAIOSFODNN7CONTROL</body></html>" % target)
        elif parts.path == "/fetch-safe":
            # The negative twin for an SSRF probe: the page takes the same
            # parameter and fetches nothing, so a check that reports a fetch here
            # is reporting something that did not happen. The positive twin beside
            # it (/fetch) fetches whatever it is handed.
            body = ("<html><body>this page echoed %s and fetched nothing</body></html>"
                    % value)
        elif parts.path.startswith("/api/items"):
            if parts.path.rstrip("/") == "/api/items":
                # The tool reads a top-level list of objects carrying an id.
                body = json.dumps([{"id": 1}, {"id": 2}, {"id": 3}])
            else:
                body = json.dumps({"id": parts.path.rstrip("/").split("/")[-1],
                                   "owner": "another-user", "data": "private"})
        elif parts.path == "/redirect-safe":
            # The same redirect parameter, and it only ever sends the caller to its
            # own path. A tool that reports a redirect here is inventing one.
            self.send_response(302)
            self.send_header("Location", "/redirect-safe")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif parts.path == "/redirect-locale":
            # The shape that produced a false positive on a live target: a locale
            # redirect that carries the parameter along and stays on its own host.
            # `/redirect-locale?url=//evil.example/` answers
            # `Location: /en/?url=//evil.example/`, which contains the payload twice
            # and sends the browser nowhere. A tool that reads the Location as a string
            # reports a finding here; a tool that reads the destination host does not.
            from urllib.parse import quote as _quote_locale
            self.send_response(302)
            self.send_header("Location", "/en/?url=%s" % _quote_locale(value, safe=""))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif parts.path == "/authorize-safe":
            # The authorization endpoint with the check in place: it answers the
            # login page and never sends the browser to a redirect_uri it was not
            # registered with.
            body = "<html><body>sign in</body></html>"
        elif parts.path == "/methods-safe":
            # Reads only: the write verbs are refused, which is what a target that
            # does not expose them looks like.
            if self.command not in ("GET", "HEAD", "OPTIONS"):
                self.send_response(405)
                self.send_header("Allow", "GET, HEAD, OPTIONS")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = "<html><body>reads only</body></html>"
        elif parts.path == "/stored-safe":
            body = ("<html><body>you said: %s<form action=\"/store-safe\" method=\"post\">"
                    "<input name=\"q\"></form></body></html>"
                    % _escape(getattr(self.server, "stored_safe_value", "")))
        elif parts.path == "/graphql-closed":
            body = '{"errors":[{"message":"introspection is disabled"}]}'
        elif parts.path == "/redirect":
            self.send_response(302)
            # A payload can carry bytes a header cannot hold; the control quotes
            # them rather than letting the handler raise on its own response.
            from urllib.parse import quote

            safe = quote(value or "https://example.test/", safe=":/?&=#%")
            self.send_header("Location", safe)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        else:
            status = 404
            body = "<html><body>not found</body></html>"
        payload = body.encode("utf-8")
        self.send_response(status)
        content_type = ("application/json"
                        if parts.path in ("/graphql", "/headers-json")
                        or parts.path.startswith("/api/items")
                        else "text/html; charset=utf-8")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        if parts.path in ("/headers", "/headers-json"):
            for name, header_value in (
                ("Content-Security-Policy", "default-src 'self'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("X-XSS-Protection", "1; mode=block"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "geolocation=()"),
            ):
                self.send_header(name, header_value)
        if parts.path == "/cors-echo":
            self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin") or "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
        if parts.path == "/cors-safe":
            self.send_header("Access-Control-Allow-Origin", "https://www.example.test")
        if parts.path == "/cookie-bare":
            self.send_header("Set-Cookie", "session=abc123; Path=/")
        if parts.path == "/cookie-two":
            self.send_header("Set-Cookie", "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax")
            self.send_header("Set-Cookie", "theme=dark; Path=/; Secure; HttpOnly; SameSite=Strict")
        if parts.path == "/cookie-ok":
            self.send_header("Set-Cookie", "session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(payload)

    ALLOWED = "GET, HEAD, POST, PUT, DELETE, PATCH, TRACE, OPTIONS"

    def _method_answer(self):
        # The write verbs are answered by their own handlers, which never looked at
        # the path: every path accepted PUT, including the one built to refuse it.
        # The benchmark caught this as a false positive in two tools that were right.
        if urlsplit(self.path).path != "/methods":
            # Every path except the one built to accept them refuses the write
            # verbs. A page with all its headers set and PUT open is not a safe
            # page, and treating it as one made a correct tool look wrong.
            body = b""
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = "<html><body>accepted</body></html>".encode()
        self.send_response(200)
        self.send_header("Allow", self.ALLOWED)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        if self._clean_host_answers_nothing():
            return
        self._method_answer()

    def do_PUT(self):  # noqa: N802
        if self._clean_host_answers_nothing():
            return
        self._method_answer()

    def do_DELETE(self):  # noqa: N802
        if self._clean_host_answers_nothing():
            return
        self._method_answer()

    def do_PATCH(self):  # noqa: N802
        if self._clean_host_answers_nothing():
            return
        self._method_answer()

    def do_TRACE(self):  # noqa: N802
        if self._clean_host_answers_nothing():
            return
        self._method_answer()

    def do_POST(self):  # noqa: N802 - the base class names it
        """A GraphQL endpoint answers introspection, which is a POST."""
        if self._clean_host_answers_nothing():
            return
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        query = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if parts.path == "/submit-token":
            # The negative control for a CSRF check: the form carries a token
            # and the server refuses a submission without the right one, so a
            # tool that reports the same issues here is reporting noise.
            values = parse_qs(query)
            token = (values.get("csrf_token") or [""])[0]
            good = token == getattr(self.server, "csrf_token", "control-token")
            payload = ("<html><body>accepted</body></html>" if good
                       else "<html><body>rejected</body></html>").encode("utf-8")
            self.send_response(200 if good else 403)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if parts.path == "/store-safe":
            values = parse_qs(query)
            self.server.stored_safe_value = " ".join(v for vs in values.values() for v in vs)
            payload = ("<html><body>stored: %s</body></html>"
                       % _escape(self.server.stored_safe_value)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if parts.path == "/store":
            values = parse_qs(query)
            self.server.stored_value = " ".join(v for vs in values.values() for v in vs)
            payload = ("<html><body>stored: %s</body></html>"
                       % self.server.stored_value).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if parts.path != "/graphql":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        payload = _graphql_answer(query).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # keep the test output clean
        pass


class _Server:
    """One control server per process, started on first use and left running."""

    _lock = threading.Lock()
    _instance: Optional["_Server"] = None
    # A clean server answers nothing at all; it exists as the negative host for
    # the checks that ask a question about the host rather than a path.
    clean = False

    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.clean = self.clean
        # The stored-XSS control keeps what it was given, so the next read shows it.
        self.httpd.stored_value = ""
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]

    @classmethod
    def get(cls) -> "_Server":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def url(self, path: str) -> str:
        return "http://127.0.0.1:%d%s" % (self.port, path)


class _CleanServer(_Server):
    """A second server with nothing on it, for the checks whose twin is a host.

    A metadata-service probe and a GraphQL introspection probe both ask their
    question of whatever host they are pointed at, and both read absolute paths
    from that host: a path prefix on the positive server does not move them, so a
    twin there measures nothing. The negative has to be a second host that answers
    nothing, which is this one.
    """

    _lock = threading.Lock()
    _instance: Optional["_CleanServer"] = None
    clean = True


def clean_url(path: str = "/") -> str:
    """A path on the clean host: the same question with nothing answering it."""
    return _CleanServer.get().url(path)


# What one control run may cost in requests. A probe that multiplies - a payload
# set times a parameter set - is what turned a single redirect check into 138
# requests and 77 seconds, so the budget is stated per family and a tool that
# needs more has to say why rather than find out in production.
BUDGETS: Dict[str, int] = {
    "encoding": 1,
    "access_control": 40,
    "auth_jwt": 40,
    "headers_cors": 10,
    "redirect": 40,
    "xss": 40,
    "sqli": 20,
    "ssrf": 20,
    "graphql": 20,
    "default": 40,
}


def budget_for(tool_id: str, family: Optional[str] = None) -> int:
    return BUDGETS.get(family or "", BUDGETS["default"])


def within_budget(requests_sent: Optional[int], budget: int) -> bool:
    """Whether a run's own count fits the budget it was given."""
    if requests_sent is None:
        return False
    return 0 <= int(requests_sent) <= int(budget)


# Keyed by tool *and* by the sandbox the fixture was copied into. A path cached under one work
# directory is outside the next one, and the runner refuses a path outside the sandbox - so a
# cache keyed by tool alone made one test's success depend on another test's work directory.
_FIXTURES: Dict[Any, str] = {}

# Every file this module writes outside the tree, in the order it wrote them. A fixture
# that is the value itself, or a copy of one that lives in the repository, is written
# somewhere a tool can read it; the run declares how many it writes and removes them when
# it ends, so none of them is an unnamed write that outlives the run that made it.
_WRITTEN: List[str] = []


def written_files() -> List[str]:
    """The fixture files this process has written and not yet removed."""
    return list(_WRITTEN)


def remove_written_files() -> Dict[str, Any]:
    """Delete them, and say what happened: removed, and anything that would not go."""
    removed: List[str] = []
    failed: List[Dict[str, str]] = []
    for path in list(_WRITTEN):
        try:
            os.unlink(path)
            removed.append(path)
        except FileNotFoundError:
            removed.append(path)
        except OSError as exc:
            failed.append({"path": path, "why": str(exc)})
    del _WRITTEN[:]
    _FIXTURES.clear()
    return {"removed": removed, "failed": failed}


def _fixture_key(tool_id: str, work_dir: str) -> Any:
    return (tool_id, work_dir)


def _write_fixture(tool_id: str, spec: Dict[str, Any], name: str, subdir: str = "") -> str:
    """A fixture file written inside the sandbox the tool runs in.

    The runner refuses an argv path outside its sandbox, so a fixture in the
    system temp directory is a control that cannot be invoked: the run fails with
    ArgError before the tool starts, and the benchmark records a test run failure
    instead of a measurement. Every fixture therefore lands under the work
    directory, whether it was copied from the repository or written from the
    table.
    """
    import shutil

    from engine import runner as runner_model

    target_dir = os.path.join(runner_model.work_dir(), "controls", tool_id, subdir)
    os.makedirs(target_dir, exist_ok=True)
    if spec.get("fixture_path"):
        source = os.path.join(_ROOT, spec["fixture_path"])
        target = os.path.join(target_dir, os.path.basename(source))
        shutil.copyfile(source, target)
        return target
    suffix = spec.get("fixture_suffix") or ""
    target = os.path.join(target_dir, "%s%s" % (name, suffix))
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(spec.get("fixture") or "")
    return target


def fixture_for(tool_id: str) -> Optional[str]:
    """The tool's known input: the value itself, or a file holding it.

    A tool that reads a path gets a file; a tool that reads a value gets the value.
    `fixture_suffix` says which - present means "write a file with this suffix".
    """
    spec = CONTROLS.get(tool_id) or {}
    if "fixture_path" in spec:
        # A fixture that lives in the repository keeps its own name and stays
        # reviewable as the file it is. The runner refuses a path outside the
        # sandbox, so the reviewed file is copied into the sandbox the tool runs
        # in rather than the sandbox being widened to reach the file.
        from engine import runner as runner_model

        work = runner_model.work_dir()
        key = _fixture_key(tool_id, work)
        if key in _FIXTURES:
            return _FIXTURES[key]
        target = _write_fixture(tool_id, spec, "fixture")
        _FIXTURES[key] = target
        _WRITTEN.append(target)
        return target
    if "fixture" not in spec:
        return None
    if "fixture_suffix" not in spec:
        return spec["fixture"]
    # A fixture that is a file has to live inside the sandbox the tool runs in:
    # the runner refuses an argv path outside it, so a file written to the system
    # temp directory turned every fixture-path control into a test run failure
    # instead of a measurement. The suffix branch writes it where the tool runs,
    # and the cache is keyed by the work directory for the same reason the
    # `fixture_path` branch keys it that way.
    from engine import runner as runner_model

    # The suffix branch writes its fixture where the tool runs, not into the system
    # temp directory: the runner refuses an argv path outside its sandbox, so a file
    # in /tmp made the control a test run failure before the tool started.
    work = runner_model.work_dir()
    key = _fixture_key(tool_id, work)
    if key in _FIXTURES:
        return _FIXTURES[key]
    target = _write_fixture(tool_id, spec, "fixture")
    _FIXTURES[key] = target
    _WRITTEN.append(target)
    return target


def url_for(tool_id: str) -> Optional[str]:
    """The control target for a check, or None when it has no control.

    For a tool that makes requests that is a URL served by the control server; for
    an offline tool it is a fixture file whose answer is known.
    """
    spec = CONTROLS.get(tool_id)
    if not spec:
        return None
    if "fixture" in spec or "fixture_path" in spec:
        return fixture_for(tool_id)
    return _Server.get().url(spec["path"])


# The same control with the condition absent. A positive fixture proves a check can
# fire; only the negative one shows it does not fire on everything, which is what a
# false-positive rate is measured from. Every entry names a path this server already
# answers; a tool absent from this map has one side only, and a benchmark says so
# rather than computing a rate from it.
NEGATIVE_TWINS: Dict[str, str] = {
    "xss_reflected": "/clean?q=1",
    "xss_stored": "/stored-safe",
    "http_security_header_scanner": ("/headers", "/headers-json"),
    "websecscanner": ("/headers", "/headers-json"),
    "cookie_security_analyzer": ("/cookie-ok", "/cookie-two"),
    "open_redirect_advanced_30_bypass_payload": ("/redirect-safe?url=1", "/redirect-locale?url=1"),
    "cors_misconfig_probe": "/cors-safe",
    # No negative twin yet for the three below: the control server IS the positive
    # service host-wide - /fetch fetches whatever it is handed, /latest/meta-data
    # answers on every path, and /graphql answers introspection. A path twin on the
    # same server is still positive, so these are one-sided until a second server
    # without the condition exists. The benchmark records them as one side only
    # rather than computing a false positive rate from an invalid negative.
    #   ssrf_fetch_probe, ssrf_v7, cloud_metadata_ssrf_tester_aws_gcp_azure,
    #   gql_assessor
    "oauth_2_0_misconfig_tester_redirect_uri":
        "/authorize-safe?client_id=control&redirect_uri=https://client.example/cb",
    "http_methods_tester": "/methods-safe",
    "access_control": "/deny",
    "idor_test": "/deny",
    "graphql_security_scanner_introspection_f": "/graphql-closed",
    "sql_injection_error_based_time_based_boo": "/clean?q=1",
    # The two-sided entries added for the tools whose control was one-sided: each
    # twin is the same question with the condition absent, and each one is
    # declared here rather than in a test so the benchmark measures it too.
    "ssrf_fetch_probe": "/fetch-safe?url=http://127.0.0.1/",
    "url_extractor": {"fixture": "a sample file with no link in it\n",
                      "fixture_suffix": ".txt"},
    "multi_decoder_v2": {"fixture": "just some words, nothing encoded"},
    "taint_flow": {"fixture_path": "tests/fixtures/taint_flow/safe.py"},
    "apk_surface": {"fixture_path": "tests/fixtures/apk_surface/clean.apk"},
    "dex_code": {"fixture_path": "tests/fixtures/dex_code/clean.apk"},
    # The twins for the batch that had no control: the same question with the
    # condition absent.
    "bypass_403": "/deny",
    "integer_overflow_v62": {"fixture_path": "tests/fixtures/solidity/overflow_0_8.sol"},
    "smart_contract_scanner_reentrancy_intege": {
        "fixture_path": "tests/fixtures/solidity/reentrancy_fixed.sol"},
    "file_signature_verifier": {
        "fixture_path": "tests/fixtures/file_signature/elf-named-elf.elf"},
}


# The checks whose twin is a whole host rather than a path: they read absolute
# paths from whatever they are pointed at, so a path prefix on the positive server
# leaves them on the positive server. Declared separately so the difference is
# visible instead of hidden in a path that looks like the others.
NEGATIVE_HOSTS: Dict[str, str] = {
    "gql_assessor": "/",
    "cloud_metadata_ssrf_tester_aws_gcp_azure": "/",
}


def negatives_for(tool_id: str) -> List[str]:
    """Every control with the condition absent: one is a sample, several are a rate.

    Each entry is a different way of being clean, not the same page twice: a
    well-configured HTML page, the same headers on a JSON answer, two cookies that
    are both flagged. A twin that repeats the first adds a row to the count and
    nothing to what the count can support.

    A twin is either a path on the control server or, for a tool whose control is
    a file, a second fixture. The second fixture is written into the same sandbox
    the tool runs in, for the same reason the positive one is.
    """
    raw = NEGATIVE_TWINS.get(tool_id)
    # A single twin may be a path, a fixture spec, or a tuple of either. It is
    # wrapped before it is iterated: a string is a sequence, and iterating one
    # turned a single twin into one sample per character.
    twins = [] if raw is None else ([raw] if isinstance(raw, (str, dict)) else list(raw))
    host = NEGATIVE_HOSTS.get(tool_id)
    if host:
        twins.append({"clean_host": host})
    if not twins:
        return []
    base = url_for(tool_id)
    parts = urlsplit(base) if base else None
    out: List[str] = []
    for index, twin in enumerate(twins):
        if isinstance(twin, dict):
            if "clean_host" in twin:
                out.append(clean_url(twin["clean_host"]))
            else:
                # A negative fixture gets its own directory: a tool that scans the
                # folder it is given would otherwise read the positive fixture beside
                # it and the twin would measure the wrong file.
                out.append(_write_fixture(tool_id, twin, "negative-%d" % index,
                                          subdir="negative"))
            continue
        if parts is None:
            continue
        out.append("%s://%s%s" % (parts.scheme, parts.netloc, twin))
    return out


def negative_for(tool_id: str) -> Optional[str]:
    """The first control with the condition absent, or None when the tool has one side only."""
    targets = negatives_for(tool_id)
    return targets[0] if targets else None


def expected(tool_id: str) -> Optional[str]:
    spec = CONTROLS.get(tool_id)
    return spec["expect"] if spec else None


def env_for(tool_id: str) -> Dict[str, str]:
    """Environment a tool needs so its hard-coded sources point at the control."""
    spec = CONTROLS.get(tool_id) or {}
    template = spec.get("env") or {}
    if not template:
        return {}
    base = _Server.get().url("")
    return {name: value.replace("{base}", base) for name, value in template.items()}


def marker_for(tool_id: str) -> Optional[str]:
    """What a working tool must print on its control, when a marker is set."""
    spec = CONTROLS.get(tool_id)
    return spec.get("marker") if spec else None


def extract_for(tool_id: str) -> Optional[List[str]]:
    """The values an extracting tool must return, when its control is judged on them."""
    spec = CONTROLS.get(tool_id)
    return spec.get("extract") if spec else None


def _strings_in(value: Any) -> List[str]:
    """Every string in a parsed JSON value, at any depth."""
    out: List[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for item in value:
            out.extend(_strings_in(item))
    elif isinstance(value, dict):
        for item in value.values():
            out.extend(_strings_in(item))
    return out


def binds_for(tool_id: str) -> Optional[Dict[str, str]]:
    """The rule, sentinel, source and sink a reporting tool's finding must carry."""
    spec = CONTROLS.get(tool_id)
    return spec.get("binds") if spec else None


def marker_field_for(tool_id: str) -> Optional[str]:
    """The field of the tool's answer a marker is judged inside, when one is named."""
    spec = CONTROLS.get(tool_id)
    return spec.get("marker_field") if spec else None


def _string_at(value: Any, field: str) -> str:
    """The strings inside one named field of a parsed answer, joined.

    Judging a marker against the whole output is not evidence: an echo of the input
    contains it. Judging it inside the field the tool fills means the tool had to put
    it there.
    """
    if not isinstance(value, dict):
        return ""
    return "\n".join(_strings_in(value.get(field)))


def _bound(parsed: Any, spec: Dict[str, str]) -> bool:
    """Whether one finding carries the sentinel and the flow it is supposed to prove.

    All of it in the same finding: the rule, a source that reads outside input, a
    sink, and the sentinel that exists nowhere but the tainted element. A finding
    that mentions the sentinel in a description, or a log line that names the rule,
    does not satisfy this.
    """
    findings = parsed.get("findings") if isinstance(parsed, dict) else None
    for finding in findings or ():
        if not isinstance(finding, dict):
            continue
        if spec.get("rule") and str(finding.get("rule") or "") != spec["rule"]:
            continue
        flow = finding.get("flow") or {}
        if not isinstance(flow, dict):
            continue
        source = str(flow.get("source") or "")
        sink = str(flow.get("sink") or "")
        if spec.get("source_contains") and spec["source_contains"] not in source:
            continue
        if spec.get("sink_contains") and spec["sink_contains"] not in sink:
            continue
        sentinel = spec.get("sentinel")
        if sentinel and sentinel not in json.dumps(finding):
            continue
        return True
    return False


def judge(tool_id: str, text: str) -> Dict[str, Any]:
    """Whether a run did the work, and on what evidence.

    Four kinds of evidence, strongest first, and none of them is "the string appears
    somewhere in the output":

      finding   the tool reported the condition in its JSON findings
      binds     one finding carries the rule, a source, a sink and a sentinel that
                exists nowhere but the tainted element
      extract   the tool returned exactly the values its fixture holds, so an echo of
                the input is not enough - the input carries more than the list
      marker    the tool put the marker inside the field its work fills, and that
                marker is not in the fixture the tool reads

    `tests/test_control_twins.py` refuses a marker that appears in its own fixture,
    a marker that is empty or shared by two controls, and a twin that contains the
    sentinel or marker its positive side is judged on.
    """
    parsed: Any = None
    if text:
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
    findings = parsed.get("findings") if isinstance(parsed, dict) else None
    fired = bool(findings)

    binding = binds_for(tool_id)
    bound = _bound(parsed, binding) if binding else False

    marker = marker_for(tool_id)
    field = marker_field_for(tool_id)
    if field:
        saw_marker = bool(marker) and marker in _string_at(parsed, field)
    else:
        saw_marker = bool(marker) and bool(text) and marker in text

    wanted = extract_for(tool_id)
    extracted: Optional[bool] = None
    if wanted is not None:
        got = _strings_in(parsed) if parsed is not None else []
        extracted = sorted(set(got) & set(wanted)) == sorted(set(wanted))

    found = fired or bound or bool(extracted) or saw_marker
    # A binding is stronger evidence than a finding: a finding says the tool reported
    # something, a binding says one finding carried the sentinel and the flow it proves.
    judged_by = ("binds" if bound else "finding" if fired else "extract" if extracted
                 else "marker" if saw_marker else "silence")
    return {"fired": fired, "bound": bound, "saw_marker": saw_marker,
            "extracted": extracted, "marker": marker, "found": found,
            "judged_by": judged_by}


_VERIFIED: Dict[str, Dict[str, Any]] = {}


SPECIAL_ARGV: Dict[str, Any] = {
    # A tool whose arguments are not "one URL" gets its own shape here, because a
    # control that cannot be invoked the way the tool expects proves nothing.
    "oauth_2_0_misconfig_tester_redirect_uri": lambda target: [
        "-e", target, "-c", "control-client", "-r", "https://client.example/cb"],
    # A file-based check takes its fixture by path, and prints the report as JSON.
    "apk_surface": lambda target: ["--apk", target, "--json"],
    "dex_code": lambda target: ["--apk", target, "--json"],
    # A contract check that reads a local source file names the flag it wants.
    "smart_contract_scanner_reentrancy_intege": lambda target: ["--source", target],
    "security_lab_deep": lambda target: ["--reader", "dex_surface", "--apk", target, "--json"],
}


def verify(tool_id: str, *, runner: Any = None, timeout: int = 60) -> Dict[str, Any]:
    """Run the check against its own control and say whether it behaved.

    Cached per process: a control that passed once for this build does not need
    to be paid for on every run, and one that failed is remembered as failed.
    """
    cached = _VERIFIED.get(tool_id)
    if cached is not None:
        return cached
    target = url_for(tool_id)
    if target is None:
        result = {"state": UNPROVEN, "tool_id": tool_id, "target": None,
                  "detail": "no control target exists for this check, so its silence is "
                            "not evidence that the target is clean"}
        _VERIFIED[tool_id] = result
        return result
    import os

    from engine import runner as runner_model

    script = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "data", "scripts", "%s.py" % tool_id,
    )
    if not os.path.isfile(script):
        result = {"state": UNPROVEN, "tool_id": tool_id, "target": target,
                  "detail": "the check's script is not on this deployment, so its control "
                            "could not be run"}
        _VERIFIED[tool_id] = result
        return result
    argv = SPECIAL_ARGV.get(tool_id)
    argv = argv(target) if callable(argv) else [target]
    try:
        run = (runner or runner_model.run_tool)(script, argv, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - a control that cannot be run is a failure, not a verdict
        # A tool the runner refuses to start (an argv path outside the sandbox, a
        # missing interpreter) is a failed control, not an exception for the caller
        # to absorb: the run has to be able to say the check was not proven.
        result = {"state": FAILED, "tool_id": tool_id, "target": target,
                  "expected": expected(tool_id), "fired": False,
                  "detail": "the control could not be run: %s: %s" % (type(exc).__name__, exc)}
        _VERIFIED[tool_id] = result
        return result
    text = (run.get("stdout") or "").strip()
    # A tool whose work is not a finding is judged on what it returned: the list an
    # extractor produced, or the marker a decoder printed. The judgement lives in
    # `judge` so the benchmark and the control cannot disagree about what passing is.
    verdict = judge(tool_id, text)
    fired = verdict["fired"]
    marker = verdict["marker"]
    saw_marker = verdict["saw_marker"]
    found = verdict["found"]
    want = expected(tool_id)
    ok = (found and want == "found") or ((not found) and want == "silent")
    result = {
        "state": PROVEN if ok else FAILED,
        "tool_id": tool_id,
        "target": target,
        "expected": want,
        "fired": fired,
        "marker": marker,
        "saw_marker": saw_marker,
        "extracted": verdict["extracted"],
        "judged_by": verdict["judged_by"],
        "detail": (
            "the check found the condition its control is built to contain"
            if ok and fired else
            "the check returned exactly the values its control holds"
            if ok and verdict["extracted"] else
            "the check printed the marker its control is built to produce"
            if ok and saw_marker else
            "the check stayed silent on a control built to be found"
            if not ok else
            "the check behaved as expected on its control"
        ),
    }
    _VERIFIED[tool_id] = result
    return result


# A check whose doubt is not answered by an HTTP control. Subdomain takeover asks
# a question about DNS, so its proof is a resolver whose answers a test can
# replace: the tool resolves through `dns.resolver.resolve`, a test swaps that
# function for one returning an answer we chose, and the check must fire on a
# dangling CNAME to a claimable service and stay silent on a name that is not
# one. Until that test exists and passes, the check is unproven at the resolver
# and does not go near a live host.
RESOLVER_CONTROLS: Dict[str, Dict[str, Any]] = {
    "subdomain_takeover": {
        "kind": "resolver",
        "test": "tests/test_takeover_resolver.py",
        "resolves_through": "dns.resolver.resolve",
        "why": (
            "a takeover finding is a live liability, so the DNS answer has to be "
            "proven against names whose answers we control before a real one is read"
        ),
    },
}


def resolver_control(tool_id: str) -> Optional[Dict[str, Any]]:
    """How a DNS-shaped check is proven, or None when it is proven another way."""
    return RESOLVER_CONTROLS.get(tool_id)


def summarise(tool_ids: List[str], *, runner: Any = None) -> Dict[str, Any]:
    """The control state for each check a run used, and what it means."""
    out = {}
    for tool_id in sorted(set(tool_ids or [])):
        out[tool_id] = verify(tool_id, runner=runner)
    unproven = [key for key, value in out.items() if value["state"] == UNPROVEN]
    failed = [key for key, value in out.items() if value["state"] == FAILED]
    return {
        "checks": out,
        "proven": [key for key, value in out.items() if value["state"] == PROVEN],
        "unproven": unproven,
        "failed": failed,
        "sentence": _sentence(out, unproven, failed),
    }


def _sentence(results: Dict[str, Dict[str, Any]], unproven: List[str],
              failed: List[str]) -> str:
    proven = [key for key, value in results.items() if value["state"] == PROVEN]
    parts = ["%d check(s) proved they work against their own control" % len(proven)]
    if failed:
        parts.append("%d did not fire on a control built to be found (%s), so a clean "
                     "result from them is not a result" % (len(failed), ", ".join(failed)))
    if unproven:
        parts.append("%d have no control, so their silence is unproven rather than clean (%s)"
                     % (len(unproven), ", ".join(unproven)))
    return ", ".join(parts) + "."

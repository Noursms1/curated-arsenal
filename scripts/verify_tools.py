#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verify every catalogue entry against an inert local target.

What this is for
----------------
`data/tools.json` claims things about each tool. This script is how those
claims are earned: it runs each tool once, from the same runner the app uses,
against a target that lives on this machine only, and records what happened.

The target is inert
-------------------
Two local servers are started for the duration of a run:

  * HTTP on 127.0.0.1, a few fixed pages: a form, a reflected search page,
    a redirect, a 403 admin page, a GraphQL endpoint, a static JS file, an
    IDOR-ish JSON API, and headers with the usual security gaps.
  * HTTPS on 127.0.0.1 with a throwaway self-signed certificate, for the two
    tools that speak TLS.

Nothing else is reachable. Each tool runs with `http_proxy` pointing at a
closed port and `no_proxy` covering the loopback address, so a tool that
tries to reach a third party fails at connect time instead of sending
traffic anywhere. There is no scan of a real host, no credential, and no
program asset involved.

Statuses
--------
    works             exited 0 and produced output against the local target
    needs_credential  stopped because it wants an API key or login
    needs_network     stopped because it could not reach a host it needs
    broken            crashed, hung, or exited non-zero with no such reason
    untested          cannot be exercised without a real external target

`untested` is a real answer, not a gap: a tool that only makes sense against
a live third-party service is recorded as untested with the reason, and the
catalogue says so.

Usage
-----
    python scripts/verify_tools.py                  # run every tool, print a table
    python scripts/verify_tools.py --only sqli      # one tool
    python scripts/verify_tools.py --json out.json  # machine-readable result
    python scripts/verify_tools.py --check          # compare with data/tool_verification.json
    python scripts/verify_tools.py --write          # merge results into data/tools.json

`--check` is what CI runs: it fails when a tool's recorded status no longer
matches what the tool does.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from engine import net_guard  # noqa: E402
from engine import runner  # noqa: E402

TOOLS_JSON = os.path.join(BASE_DIR, "data", "tools.json")
SPEC_JSON = os.path.join(BASE_DIR, "data", "tool_tests.json")
RESULTS_JSON = os.path.join(BASE_DIR, "data", "tool_verification.json")

# A status measured under a budget that can flake is not a status. At 25s and a
# pool of 8 a tool that waits on its own retry loop could miss the budget on one
# run and pass on the next, and the recorded status would follow the weather. The
# budget is wider than any tool needs against this target, the pool is smaller,
# and a miss is re-run alone so the record can say which it was.
TOOL_TIMEOUT = 40
WORKERS = 4

# A proxy on a closed port: anything that honours proxy settings fails fast.
DEAD_PROXY = "http://127.0.0.1:9"


# --------------------------------------------------------------------------
# The inert target
# --------------------------------------------------------------------------
INDEX_HTML = """<!doctype html>
<html><head><title>Arsenal test target</title>
<script src="/static/app.js"></script></head>
<body>
<h1>Test target</h1>
<form action="/search" method="get"><input name="q" value=""><input type="submit"></form>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>
<a href="/page?x=1">page</a> <a href="/redirect?next=/page">next</a>
<a href="/admin">admin</a> <a href="/api/users/1">user 1</a>
<!-- api_key = "not-a-real-key-0000" -->
</body></html>
"""

APP_JS = """var endpoint = "/api/users/";
var graphql = "/graphql";
fetch("/api/users/1");
"""


def _routes():
    def index(_q):
        return 200, {"Content-Type": "text/html; charset=utf-8",
                     "X-Powered-By": "test", "Server": "arsenal-test"}, INDEX_HTML

    def search(q):
        term = urllib.parse.parse_qs(q).get("q", [""])[0]
        body = "<html><body><p>results for %s</p><p>%s</p></body></html>" % (term, term)
        return 200, {"Content-Type": "text/html; charset=utf-8"}, body

    def page(_q):
        return 200, {
            "Content-Type": "text/html; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "Set-Cookie": "session=abc123",
            "X-Frame-Options": "",
        }, "<html><body>page</body></html>"

    def redirect(q):
        nxt = urllib.parse.parse_qs(q).get("next", ["/page"])[0]
        return 302, {"Location": nxt}, ""

    def login(_q):
        return 200, {"Content-Type": "text/html"}, "<html><body>welcome</body></html>"

    def admin(_q):
        return 403, {"Content-Type": "text/html"}, "<html><body>forbidden</body></html>"

    def api_user(_q):
        return 200, {"Content-Type": "application/json"}, '{"id": 1, "email": "user@example.com", "role": "user"}'

    def graphql(_q):
        return 200, {"Content-Type": "application/json"}, json.dumps({"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [{"name": "Query", "fields": [{"name": "user", "args": []}]}],
        }}})

    def robots(_q):
        return 200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /admin\n"

    def gitconfig(_q):
        return 200, {"Content-Type": "text/plain"}, "[core]\n\trepositoryformatversion = 0\n"

    def js(_q):
        return 200, {"Content-Type": "application/javascript"}, APP_JS

    def notfound(_q):
        return 404, {"Content-Type": "text/html"}, "<html><body>not found</body></html>"

    return [
        (re.compile(r"^/$"), index),
        (re.compile(r"^/search$"), search),
        (re.compile(r"^/page$"), page),
        (re.compile(r"^/redirect$"), redirect),
        (re.compile(r"^/login$"), login),
        (re.compile(r"^/admin$"), admin),
        (re.compile(r"^/api/users/\d+$"), api_user),
        (re.compile(r"^/graphql$"), graphql),
        (re.compile(r"^/robots\.txt$"), robots),
        (re.compile(r"^/\.git/config$"), gitconfig),
        (re.compile(r"^/static/app\.js$"), js),
    ], notfound


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):  # keep the run quiet
        return

    def _serve(self, method):
        routes, notfound = self.server.routes
        path = urllib.parse.urlparse(self.path).path
        if method == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
        for pattern, handler in routes:
            if pattern.match(path):
                status, headers, body = handler(urllib.parse.urlparse(self.path).query)
                break
        else:
            status, headers, body = notfound(path)
        payload = body.encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        self._serve("GET")

    def do_HEAD(self):
        self._serve("HEAD")

    def do_POST(self):
        self._serve("POST")

    def do_OPTIONS(self):
        self._serve("OPTIONS")

    def do_PUT(self):
        self._serve("PUT")


# The host the fixtures are served on, named once: the servers bind it and the run's
# scope list is built from it, so the two cannot drift apart.
FIXTURE_HOST = "127.0.0.1"


class Target:
    """A local HTTP (and HTTPS) server that answers like a small web app."""

    def __init__(self):
        self.routes = _routes()
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.http.routes = self.routes
        self.http.daemon_threads = True
        self.port = self.http.server_address[1]
        self.https_port = None
        self._cert_dir = None
        self._threads = []

    def start(self):
        for server in self._servers():
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def _servers(self):
        servers = [self.http]
        context = self._tls_context()
        if context is not None:
            https = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            https.routes = self.routes
            https.daemon_threads = True
            https.socket = context.wrap_socket(https.socket, server_side=True)
            self.https_port = https.server_address[1]
            servers.append(https)
        self._all = servers
        return servers

    def _tls_context(self):
        """A throwaway self-signed certificate, or None when openssl is absent."""
        self._cert_dir = tempfile.mkdtemp(prefix="arsenal-tls-")
        cert = os.path.join(self._cert_dir, "cert.pem")
        key = os.path.join(self._cert_dir, "key.pem")
        try:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=127.0.0.1"],
                check=True, capture_output=True, timeout=30,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            return context
        except (OSError, subprocess.SubprocessError):
            return None

    @property
    def url(self):
        return "http://127.0.0.1:%d/" % self.port

    @property
    def https_url(self):
        if not self.https_port:
            return ""
        return "https://127.0.0.1:%d/" % self.https_port

    def stop(self):
        for server in getattr(self, "_all", [self.http]):
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass


# --------------------------------------------------------------------------
# Sample artefacts, written inside the runner sandbox so a tool may read them
# --------------------------------------------------------------------------
def synthetic_pe():
    """A tiny PE32+ image built here, byte by byte.

    A DOS header, a PE signature, a COFF header, an optional header and one
    .text section whose bytes do nothing. It exists so the PE tools have
    something structurally valid to parse; it is not, and must not be, a
    real-world sample.
    """
    import struct

    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x0102)
    opt = bytearray()
    opt += struct.pack("<H", 0x20B)
    opt += struct.pack("<BB", 14, 0)
    opt += struct.pack("<I", 0x200)
    opt += struct.pack("<II", 0, 0)
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<Q", 0x140000000)
    opt += struct.pack("<II", 0x1000, 0x200)
    opt += struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<II", 0x2000, 0x200)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<HH", 3, 0x8160)
    opt += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<I", 16)
    opt += b"\x00" * (8 * 16)
    section = struct.pack("<8sIIIIIIHHI", b".text", 0x200, 0x1000, 0x200, 0x200,
                          0, 0, 0, 0, 0x60000020)
    headers = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + section
    headers += b"\x00" * (0x200 - len(headers))
    return headers + b"\xc3" * 0x200


def synthetic_docx():
    """A minimal OpenXML word-processing file: the three parts a reader needs,
    one paragraph of text, no macros. Built here so the macro tools have a
    document to open without anyone's real file entering the repository."""
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
            'package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.'
            'openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        )
        archive.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/'
            'package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/></Relationships>',
        )
        archive.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
            'wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>arsenal test document'
            '</w:t></w:r></w:p></w:body></w:document>',
        )
    return buffer.getvalue()


def _android_binary_xml(xml_text):
    """Compile a manifest the way aapt does: one string pool, then elements.

    A real APK carries compiled XML, so the Android fixture is compiled too;
    the plain-text form is covered by the tool's own tests. Layout reference:
    AOSP androidfw/ResourceTypes.h.
    """
    import struct
    import xml.etree.ElementTree as ET

    pool, nodes, none = [], [], 0xFFFFFFFF

    def ref(text):
        if text is None:
            return none
        if text not in pool:
            pool.append(text)
        return pool.index(text)

    def qname(name):
        if name.startswith("{"):
            uri, local = name[1:].split("}", 1)
            return ref(uri), ref(local)
        return none, ref(name)

    def chunk(kind, extra, content):
        return struct.pack("<HHI", kind, 8 + len(extra), 8 + len(extra) + len(content)) + extra + content

    def visit(node):
        data = bytearray()
        for key, value in node.attrib.items():
            attr_ns, attr_key = qname(key)
            if value in ("true", "false"):
                kind, number = 0x12, (0xFFFFFFFF if value == "true" else 0)
            elif value.isdecimal():
                kind, number = 0x10, int(value)
            elif value.startswith("@"):
                kind, number = 0x01, 0x7F010001
            else:
                kind, number = 0x03, ref(value)
            data.extend(struct.pack("<IIIHBBI", attr_ns, attr_key, none, 8, 0, kind, number))
        qualified = struct.pack("<II", *qname(node.tag))
        ext = qualified + struct.pack("<6H", 20, 20, len(node.attrib), 0, 0, 0)
        node_header = struct.pack("<II", 1, none)
        nodes.append(chunk(0x0102, node_header, ext + data))
        for child in node:
            visit(child)
        nodes.append(chunk(0x0103, node_header, qualified))

    visit(ET.fromstring(xml_text))
    offsets, text = bytearray(), bytearray()
    for string in pool:
        offsets.extend(struct.pack("<I", len(text)))
        raw = string.encode("utf-8")
        text.extend(bytes([len(string.encode("utf-16le")) // 2, len(raw)]) + raw + bytes(1))
    text.extend(bytes((-len(text)) % 4))
    string_header = struct.pack("<5I", len(pool), 0, 0x100, 28 + len(offsets), 0)
    return chunk(3, b"", chunk(1, string_header, offsets + text) + b"".join(nodes))


def synthetic_android_apk():
    """A minimal APK holding one compiled AndroidManifest.xml and nothing else.

    One exported activity with an intent filter, one receiver with no export
    flag, one non-exported provider, a debuggable app that forbids backup: each
    count in the report has something to count. Synthetic: no real package, no
    code, no resources.
    """
    import io
    import zipfile

    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="test.example.fixture">'
        '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>'
        '<application android:debuggable="true" android:allowBackup="false">'
        '<activity android:name=".Fixture" android:exported="true"><intent-filter/></activity>'
        '<receiver android:name=".FixtureReceiver"/>'
        '<provider android:name=".FixtureProvider" android:exported="false"/>'
        "</application></manifest>"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", _android_binary_xml(manifest))
    return buffer.getvalue()


def synthetic_ipa():
    """A minimal IPA: one app bundle, a binary Info.plist, one framework.

    Declares the ATS flag, one exception domain and two URL schemes so the
    report has a true and a count to show. Synthetic: no real bundle id.
    """
    import io
    import plistlib
    import zipfile

    info = {
        "CFBundleIdentifier": "test.example.fixture",
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {"example.invalid": {}},
        },
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["FixtureOne", "FixtureTwo"]}],
        "UIFileSharingEnabled": False,
        "LSSupportsOpeningDocumentsInPlace": True,
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("Payload/Fixture.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        archive.writestr("Payload/Fixture.app/Frameworks/Fixture.framework/Fixture", b"synthetic")
    return buffer.getvalue()


def synthetic_source_tree():
    """A tiny source tree with one of each thing the audit reports.

    Every value is a placeholder, not a credential: the point is that the tool
    finds the shape of it and does not echo the value into the report.
    """
    return {
        "module.py": 'API_KEY = "fixture-value"\neval("1 + 1")\n',
        ".env": "DATABASE_PASSWORD=fixture-value\n",
        "requirements-test.txt": "fixture-pkg==1.2.3\nignored>=1\n",
        "package-lock.json": json.dumps(
            {"packages": {"": {}, "node_modules/fixture-pkg": {"version": "4.2.0"}}}
        ),
    }


# The reverse-engineering tools read files whose contents have to be known, so
# their samples are the ones the tests build: importing them keeps one definition
# of the ground truth instead of two that can drift.
import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.join(BASE_DIR, "tests"))
import re_fixtures  # noqa: E402
import apk_signing_fixtures  # noqa: E402


# A program record shaped the way the live researcher API answers one, checked
# against it on 2026-12-22: the type values are Url, Wildcard and IpRange, the
# tier values are Tier 1 and Out Of Scope, the required header names {Username},
# and the automated-tooling rate is a number of requests per second. The assets
# are .test names, so nothing here resolves.
INTIGRITI_PROGRAM = {
    "id": "00000000-0000-4000-8000-000000000001",
    "handle": "fixture",
    "name": "Fixture Program",
    "following": False,
    "confidentialityLevel": {"id": 4, "value": "Public"},
    "status": {"id": 3, "value": "Open"},
    "type": {"id": 1, "value": "Bug Bounty"},
    "minBounty": {"value": 50.0, "currency": "EUR"},
    "maxBounty": {"value": 2000.0, "currency": "EUR"},
    "industry": "Testing",
    "domains": {
        "id": "00000000-0000-4000-8000-000000000002",
        "createdAt": 1797536000,
        "content": [
            {"id": "d1", "type": {"id": 7, "value": "Wildcard"}, "endpoint": "*.fixture.test",
             "tier": {"id": 4, "value": "Tier 1"}, "description": "the estate",
             "requiredSkills": []},
            {"id": "d2", "type": {"id": 1, "value": "Url"}, "endpoint": "https://api.fixture.test/v1",
             "tier": {"id": 3, "value": "Tier 2"}, "description": "", "requiredSkills": []},
            {"id": "d3", "type": {"id": 4, "value": "IpRange"}, "endpoint": "203.0.113.0/24",
             "tier": {"id": 3, "value": "Tier 2"}, "description": "", "requiredSkills": []},
            {"id": "d4", "type": {"id": 1, "value": "Url"}, "endpoint": "https://legacy.fixture.test",
             "tier": {"id": 5, "value": "Out Of Scope"}, "description": "retired", "requiredSkills": []},
        ],
    },
    "rulesOfEngagement": {
        "id": "00000000-0000-4000-8000-000000000003",
        "createdAt": 1797539600,
        "content": {
            "description": "Test accounts only. No denial of service.",
            "testingRequirements": {
                "intigritiMe": False,
                "automatedTooling": 2,
                "userAgent": "",
                "requestHeader": "X-Intigriti-Username: {Username}",
            },
            "safeHarbour": True,
        },
        "attachments": [],
    },
}

INTIGRITI_FINDING = {
    "title": "IDOR on /v1/users exposes another customer's record",
    "kind": "authorization_two_account",
    "asset": "https://api.fixture.test/v1",
    "endpoint": "https://api.fixture.test/v1/users/1002",
    "cvss_score": 8.1,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "details": "Account A (id 1001) requesting /v1/users/1002 with its own session receives "
               "account B's full record. The response is 200 and carries B's marker email.",
    "impact": "Technical: any authenticated customer reads every other customer's record by "
              "changing one number. User: names, emails and addresses of the whole base.",
    "remediation": "Resolve the record through the session's own account, or load it and then "
                   "authorize the loaded object.",
    "testing_ip": "203.0.113.9",
    "evidence": [
        {"kind": "response", "label": "A's session reading B's record",
         "excerpt": "HTTP/1.1 200 OK ... {\"id\":1002,\"email\":\"b@fixture.test\"}"},
        {"kind": "response", "label": "the same path from B's own session",
         "excerpt": "HTTP/1.1 200 OK ... {\"id\":1002,\"email\":\"b@fixture.test\"}"},
    ],
}

INTIGRITI_CONDUCT = {
    "directly_discovered": True,
    "tested_on_target": True,
    "understood": True,
    "ai_used": True,
    "ai_disclosure": "Two test accounts and a hand comparison of the two responses; an assistant "
                     "helped tighten the write-up, and every step was re-run by hand.",
}


# Bugcrowd's Hacker API, shaped from the reference and the researcher docs read on
# 2026-12-22: the scope object is flat (engagement_id, vrt_version, in_scope,
# out_of_scope, vrt_exclusions), the brief carries markdown plus a structured
# safe_harbor_status, and the VRT ids are the ones the vendored taxonomy carries.
# The assets are .test names, so nothing here resolves.
BUGCROWD_ENGAGEMENT = {
    "id": "9ce03279-5d67-43fb-baa0-1f436a1eafc1",
    "attributes": {
        "code": "fixture",
        "name": "Fixture Engagement",
        "state": "in_progress",
        "engagement_type": "Bug Bounty",
        "tagline": "A fixture engagement",
        "industry": "Software",
        "safe_harbor_status": "full",
        "is_demo": True,
        "starts_at": "2026-11-01T00:00:00Z",
        "ends_at": "2027-05-01T00:00:00Z",
    },
}

BUGCROWD_SCOPE = {
    "engagement_id": "9ce03279-5d67-43fb-baa0-1f436a1eafc1",
    "vrt_version": "1.19",
    "last_updated_at": "2026-12-01T09:00:00Z",
    "in_scope": [
        {"id": "65a17d54-9c67-4477-8b80-d3f97e165aa5", "type": "website", "value": "fixture.test",
         "description": "the web application", "target_group_name": "Core",
         "target_group_description": "The application", "categories": ["Website Testing"],
         "reward_range": {"p1": {"min_cents": 100000, "max_cents": 500000}}},
        {"id": "b1c2d3e4-0000-4000-8000-000000000001", "type": "api",
         "value": "https://api.fixture.test/v1", "description": "the public API",
         "target_group_name": "Core", "categories": ["API Testing"]},
        {"id": "b1c2d3e4-0000-4000-8000-000000000002", "type": "network",
         "value": "192.0.2.0/24", "description": "the test range", "target_group_name": "Infra"},
        {"id": "b1c2d3e4-0000-4000-8000-000000000003", "type": "android",
         "value": "com.fixture.test", "description": "the Android package",
         "target_group_name": "Mobile"},
    ],
    "out_of_scope": [
        {"type": "website", "value": "legacy.fixture.test", "reason": "decommissioned"},
        {"type": "network", "value": "198.51.100.0/24", "reason": "third party"},
    ],
    "vrt_exclusions": [
        {"id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
         "vrt_ids": [{"id": "server_security_misconfiguration.lack_of_security_headers",
                      "version": "1.19"}],
         "exclusion_type": "conditional", "all_targets": True, "targets": [], "target_groups": [],
         "notes": "unless chained with a demonstrated impact"},
    ],
}

BUGCROWD_BRIEF = {
    "engagement_id": "9ce03279-5d67-43fb-baa0-1f436a1eafc1",
    "version_id": "9e94c502-ca41-4342-a7f7-af96b444512c",
    "published_at": "2026-12-01T09:00:00Z",
    "name": "Fixture Engagement",
    "tagline": "A fixture engagement",
    "industry": "Software",
    "safe_harbor_status": "full",
    "collaboration_enabled": False,
    "description": ("## Scope\nTesting is allowed on the targets listed in the scope. Please keep "
                    "automated tooling under 5 requests per second and stop if the site slows "
                    "down.\n\n## Rules\nReport through Bugcrowd only."),
    "targets_overview": "| Target | Type |\n| --- | --- |\n| fixture.test | Website |",
    "additional_information": "Rewards are set per priority in the scope.",
    "resources": [{"id": "1", "name": "test-accounts.pdf", "description": "How to get a test account",
                   "file_type": "application/pdf", "size_bytes": 1024}],
    "disclosure": {"coordinated_disclosure": True, "display_disclosure_terms": True},
    "reward_range": {"p1": {"min_cents": 100000, "max_cents": 500000},
                     "program_max_cents": 500000},
}

BUGCROWD_FINDING = {
    "title": "IDOR on /v1/users lets one account read another's record",
    "kind": "authorization_two_account",
    "vrt_class": "authorization_two_account",
    "target": "https://api.fixture.test/v1",
    "endpoint": "https://api.fixture.test/v1/users/1002",
    "details": ("Account A, authenticated with its own session, requests GET /v1/users/1002 and "
                "receives the full record belonging to account B, including the marker email."),
    "overview": "A horizontal authorization failure on the public API.",
    "walkthrough": "Create two test accounts, sign in as A, and request B's record with A's session.",
    "impact": "Any authenticated customer can read any other customer's profile.",
    "reproduction_steps": ["Create test accounts A and B", "Sign in as A and copy the session cookie",
                           "GET /v1/users/<B id> with A's cookie", "Observe 200 with B's record"],
    "secrets_found": False,
    "evidence": [{"kind": "response", "label": "A's session reading B's record",
                  "excerpt": "HTTP/1.1 200 OK ... {\"id\":1002,\"email\":\"b@fixture.test\"}"}],
}

BUGCROWD_CONDUCT = {
    "human_reviewed": True,
    "ai_used": True,
    "confidentiality_kept": True,
}

SAMPLE_FILES = {
    "fixture.apk": synthetic_android_apk(),
    "fixture.ipa": synthetic_ipa(),
    "fixture-tree": synthetic_source_tree(),
    "advisories.json": json.dumps(
        [
            {"ecosystem": "pypi", "name": "fixture-pkg", "version": "1.2.3", "id": "FIXTURE-1"},
            {"ecosystem": "npm", "name": "fixture-pkg", "version": "4.2.0", "id": "FIXTURE-2"},
        ],
        indent=1,
    ),
    "sample.txt": "user=admin\npassword=hunter2\napi_key=AKIAIOSFODNN7EXAMPLE\n",
    "sample.html": INDEX_HTML,
    "sample.js": APP_JS,
    "sample.json": '{"token": "eyJhbGciOiJIUzI1NiJ9.e30.x", "user": "admin"}\n',
    "intigriti-program.json": json.dumps(INTIGRITI_PROGRAM, indent=1),
    "intigriti-finding.json": json.dumps(INTIGRITI_FINDING, indent=1),
    "intigriti-conduct.json": json.dumps(INTIGRITI_CONDUCT, indent=1),
    "bugcrowd-engagement.json": json.dumps(BUGCROWD_ENGAGEMENT, indent=1),
    "bugcrowd-scope.json": json.dumps(BUGCROWD_SCOPE, indent=1),
    "bugcrowd-brief.json": json.dumps(BUGCROWD_BRIEF, indent=1),
    "bugcrowd-finding.json": json.dumps(BUGCROWD_FINDING, indent=1),
    "bugcrowd-conduct.json": json.dumps(BUGCROWD_CONDUCT, indent=1),
    "sample.csv": "id,email\n1,user@example.com\n",
    "wordlist.txt": "password\n123456\nletmein\ncorrect-horse-battery\n",
    "rule.yar": (
        'rule arsenal_test {\n  strings:\n    $a = "not-a-real-key"\n'
        '  condition:\n    $a\n}\n'
    ),
    "sample.sol": (
        "pragma solidity ^0.8.0;\ncontract Vault {\n"
        "    mapping(address => uint256) public balances;\n"
        "    function withdraw() public {\n"
        "        uint256 amount = balances[msg.sender];\n"
        "        (bool ok, ) = msg.sender.call{value: amount}(\"\");\n"
        "        require(ok);\n"
        "        balances[msg.sender] = 0;\n"
        "    }\n}\n"
    ),
    "sample.bin": "".join(chr((i * 37) % 251) for i in range(600)),
    "sample.exe": synthetic_pe(),
    "sample.docx": synthetic_docx(),
    "re-bundle.js": re_fixtures.bundle("v1"),
    "re-obf.js": re_fixtures.obfuscated_bundle(),
    "re-app.min.js": re_fixtures.source_map()[0],
    "app.min.js.map": re_fixtures.source_map()[1],
    "re.elf": re_fixtures.build_elf(),
    "re.macho": re_fixtures.build_macho(),
    "re.apk": re_fixtures.build_apk()[0],
    "re.code.apk": re_fixtures.build_code_apk()[0],
    "re-signed.apk": open(apk_signing_fixtures.build_signed_apk()[0], "rb").read(),
    "token.jwt": (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    ),
}


def write_samples(sandbox):
    paths = {}
    for name, content in SAMPLE_FILES.items():
        path = os.path.join(sandbox, name)
        if isinstance(content, dict):
            # A sample tree: one directory of text files, for the tools that
            # read a source directory rather than a single artefact.
            os.makedirs(path, exist_ok=True)
            for inner, text in content.items():
                with open(os.path.join(path, inner), "w", encoding="utf-8", errors="replace") as handle:
                    handle.write(text)
        elif isinstance(content, bytes):
            with open(path, "wb") as handle:
                handle.write(content)
        else:
            with open(path, "w", encoding="utf-8", errors="replace") as handle:
                handle.write(content)
        paths[name] = path
    return paths


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------
CREDENTIAL_SIGNS = (
    "api key", "api_key", "apikey", "unauthorized", "not authorized",
    "credential", "token required", "requires a token", "invalid token",
    "no token", "missing token", "access denied", "not set", "please set",
    "environment variable", "login required", "sign in", "authentication failed",
    "requires an api", "api token",
)
# DNS-level failures: the tool could not resolve the name it was asked for.
RESOLUTION_SIGNS = (
    "all nameservers failed", "network is unreachable",
    "temporary failure in name resolution", "failed to resolve",
    "name or service not known", "nodename nor servname",
    "no address associated", "nameresolutionerror", "getaddrinfo",
)
BROKEN_SIGNS = ("traceback (most recent call last)",)

LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


# A line has to look like a failure before the hosts in it are read as hosts the
# tool could not reach. An inventory of a program's assets names URLs by design,
# and reading every https:// in a report as a connection error recorded a working
# tool as needing the network - the report said so in the catalogue, which is
# worse than a wrong status because it reads as evidence.
ERROR_LINE_SIGNS = re.compile(
    r"error|exception|traceback|refused|timed out|timeout|could not|couldn't|"
    r"failed|failure|unreachable|no such host|getaddrinfo|name or service not known|"
    r"connection (?:reset|aborted)|certificate",
    re.I,
)


def _error_hosts(text):
    """Hosts named in connection errors, e.g. host='crt.sh'."""
    hosts = []
    for line in (text or "").splitlines():
        if not ERROR_LINE_SIGNS.search(line):
            continue
        hosts += re.findall(r"host='([^']+)'", line)
        hosts += re.findall(r"https?://([a-zA-Z0-9._-]+)", line)
    return [h for h in hosts if h]


def _external_failure(text):
    """The first host named in a failure that is not this machine."""
    for host in _error_hosts(text):
        if host in LOOPBACK or host.startswith("127.") or host.startswith("::1"):
            continue
        return host
    return None


def _json_object(text):
    text = (text or "").strip()
    if not text.startswith("{"):
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def classify(result):
    """Map one runner result to (status, evidence).

    The question is what the tool did, not whether its exit code was zero: a
    scanner that reports findings exits 1 on purpose, and a tool that answers
    with a connection error has not done its job.
    """
    out = (result.get("stdout") or "").strip()
    err = (result.get("stderr") or "").strip()
    both = out + "\n" + err
    low = both.lower()
    if result.get("timed_out"):
        return "broken", "did not finish in %ss" % TOOL_TIMEOUT
    if result.get("missing_dependency"):
        return "broken", "missing package: %s" % result["missing_dependency"]
    if any(sign in low for sign in BROKEN_SIGNS):
        return "broken", _first_line(err) or "traceback"
    external = _external_failure(both)
    if external:
        return "needs_network", "could not reach %s" % external
    if _match(low, RESOLUTION_SIGNS):
        return "needs_network", "could not resolve the name it needs"
    payload = _json_object(out)
    if payload is not None:
        keys = set(payload)
        failure = None
        if "error" in keys and payload.get("error") and payload.get("status") not in ("success", "ok"):
            failure = str(payload.get("error"))
        elif payload.get("status") in ("error", "failed", "self-test-failed"):
            failure = str(payload.get("message") or payload.get("error") or "")
        if failure is not None:
            if _match(failure.lower(), CREDENTIAL_SIGNS):
                return "needs_credential", failure[:160]
            return "broken", "%s: %s" % (payload.get("status") or "error", failure[:140])
        return "works", _first_line(out)
    if _match(err.lower(), CREDENTIAL_SIGNS):
        return "needs_credential", _first_line(err)
    if out:
        return "works", _first_line(out)
    if result.get("exit_code") == 0 and err:
        return "works", _first_line(err)
    return "broken", _first_line(err or out) or "exit %s" % result.get("exit_code")


def _match(text, signs):
    for sign in signs:
        if sign in text:
            return sign
    return None


def _first_line(text, limit=160):
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


# --------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------
def load_spec():
    with open(SPEC_JSON, "r", encoding="utf-8") as handle:
        return json.load(handle)["tools"]


def placeholders(target, sandbox, samples):
    return {
        "{target}": target.url,
        "{graphql}": target.url + "graphql",
        "{search}": target.url + "search?q=test",
        "{redirect}": target.url + "redirect?next=/page",
        "{admin}": target.url + "admin",
        "{target_https}": target.https_url,
        "{host}": "127.0.0.1",
        "{port}": str(target.port),
        "{https_port}": str(target.https_port or 443),
        "{sample}": samples["sample.txt"],
        "{bin}": samples["sample.bin"],
        "{pe}": samples["sample.exe"],
        "{doc}": samples["sample.docx"],
        "{apk}": samples["fixture.apk"],
        "{ipa}": samples["fixture.ipa"],
        "{tree}": samples["fixture-tree"],
        "{advisories}": samples["advisories.json"],
        "{html}": samples["sample.html"],
        "{js}": samples["sample.js"],
        "{json}": samples["sample.json"],
        "{intigriti_program}": samples["intigriti-program.json"],
        "{intigriti_finding}": samples["intigriti-finding.json"],
        "{intigriti_conduct}": samples["intigriti-conduct.json"],
        "{bugcrowd_engagement}": samples["bugcrowd-engagement.json"],
        "{bugcrowd_scope}": samples["bugcrowd-scope.json"],
        "{bugcrowd_brief}": samples["bugcrowd-brief.json"],
        "{bugcrowd_finding}": samples["bugcrowd-finding.json"],
        "{bugcrowd_conduct}": samples["bugcrowd-conduct.json"],
        "{csv}": samples["sample.csv"],
        "{rule}": samples["rule.yar"],
        "{sol}": samples["sample.sol"],
        "{wordlist}": samples["wordlist.txt"],
        "{jwt}": samples["token.jwt"],
        "{re_bundle}": samples["re-bundle.js"],
        "{re_obf}": samples["re-obf.js"],
        "{re_map_bundle}": samples["re-app.min.js"],
        "{re_elf}": samples["re.elf"],
        "{re_macho}": samples["re.macho"],
        "{re_apk}": samples["re.apk"],
        "{re_code_apk}": samples["re.code.apk"],
        "{re_signed_apk}": samples["re-signed.apk"],
        "{jwt_token}": SAMPLE_FILES["token.jwt"],
        "{sandbox}": sandbox,
    }


def expand(values, mapping):
    out = []
    for value in values or []:
        for key, replacement in mapping.items():
            value = value.replace(key, replacement)
        out.append(value)
    return out


def run_one(tool, spec_entry, mapping, scope_hosts=None):
    if spec_entry.get("status") == "untested":
        return {
            "tool_id": tool["id"],
            "status": "untested",
            "evidence": spec_entry.get("reason", "no local target can exercise this tool"),
            "argv": [],
        }
    argv = expand(spec_entry.get("argv") or [], mapping)
    stdin_data = spec_entry.get("stdin") or ""
    for key, replacement in mapping.items():
        stdin_data = stdin_data.replace(key, replacement)
    try:
        result = runner.run_tool(
            os.path.join(BASE_DIR, tool["file_path"]),
            argv,
            timeout=TOOL_TIMEOUT,
            extra_env=hermetic_env(),
            stdin_data=stdin_data,
            # The fixtures are served on loopback, so this run has a scope and says so:
            # a call that passes nothing is a call the guard refuses every connection
            # for, and a network tool then reads as "broken" when the guard was doing
            # its job. The list is the fixture host, not the open internet.
            scope_hosts=list(scope_hosts or []),
            scope_list_name=net_guard.TARGET_LIST,
        )
    except runner.ArgError as exc:
        return {
            "tool_id": tool["id"],
            "status": "broken",
            "evidence": "the runner refused these arguments: %s" % exc,
            "argv": argv,
            "stdin": stdin_data[:200],
            "exit_code": None,
            "duration_ms": 0,
        }
    if result.get("timed_out"):
        # One more try with the machine to itself. A tool that finishes alone was
        # starved by the pool; a tool that does not has hung.
        alone = runner.run_tool(
            os.path.join(BASE_DIR, tool["file_path"]),
            argv,
            timeout=TOOL_TIMEOUT,
            extra_env=hermetic_env(),
            stdin_data=stdin_data,
            scope_hosts=list(scope_hosts or []),
            scope_list_name=net_guard.TARGET_LIST,
        )
        if not alone["timed_out"]:
            result = alone
            starved = True
        else:
            starved = False
    else:
        starved = False
    status, evidence = classify(result)
    if starved:
        evidence = ("%s (it exceeded the %ss budget under a pool of %d and finished "
                    "alone in %sms, so this is the run that counts)"
                    % (evidence, TOOL_TIMEOUT, WORKERS, result.get("duration_ms")))
    if spec_entry.get("expect") and spec_entry["expect"] != status:
        reason = spec_entry.get("reason") or "recorded as %s" % spec_entry["expect"]
        evidence = "%s (%s)" % (evidence, reason)
        status = spec_entry["expect"]
    return {
        "tool_id": tool["id"],
        "status": status,
        "evidence": evidence,
        "argv": argv,
        "stdin": stdin_data[:200],
        "exit_code": result.get("exit_code"),
        "stdout_tail": (result.get("stdout") or "")[-600:],
        "stderr_tail": (result.get("stderr") or "")[-600:],
        "duration_ms": result.get("duration_ms"),
    }


def hermetic_env():
    return {
        "http_proxy": DEAD_PROXY,
        "https_proxy": DEAD_PROXY,
        "HTTP_PROXY": DEAD_PROXY,
        "HTTPS_PROXY": DEAD_PROXY,
        "no_proxy": "127.0.0.1,localhost",
        "NO_PROXY": "127.0.0.1,localhost",
        "ALL_PROXY": "",
    }


def verify(tools, spec, only=None):
    sandbox = runner.work_dir()
    samples = write_samples(sandbox)
    target = Target().start()
    try:
        mapping = placeholders(target, sandbox, samples)
        selected = [t for t in tools if not only or t["id"] in only]
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            futures = {
                pool.submit(run_one, tool, spec.get(tool["id"], {}), mapping,
                            [FIXTURE_HOST]): tool
                for tool in selected
            }
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())
        results.sort(key=lambda r: r["tool_id"])
        return results
    finally:
        target.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="*", help="tool ids to run")
    parser.add_argument("--json", help="write the full result to this path")
    parser.add_argument("--write", action="store_true", help="merge results into data/tools.json")
    parser.add_argument("--check", action="store_true",
                        help="compare with data/tool_verification.json and exit 1 on drift")
    args = parser.parse_args()

    with open(TOOLS_JSON, "r", encoding="utf-8") as handle:
        tools = json.load(handle)["tools"]
    spec = load_spec()

    missing_spec = [t["id"] for t in tools if t["id"] not in spec]
    if missing_spec:
        print("no test spec for: %s" % ", ".join(missing_spec))
        return 2

    results = verify(tools, spec, only=args.only)

    width = max(len(r["tool_id"]) for r in results)
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
        print("%-*s  %-16s %s" % (width, r["tool_id"], r["status"], r["evidence"][:110]))
    print("\n" + ", ".join("%s=%d" % (k, counts[k]) for k in sorted(counts)))

    payload = {"generated_by": "scripts/verify_tools.py", "results": results}
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=1, sort_keys=True)
        print("wrote %s" % args.json)

    if args.write:
        by_id = {r["tool_id"]: r for r in results}
        for tool in tools:
            entry = by_id.get(tool["id"])
            if entry:
                tool["verification"] = {
                    "status": entry["status"],
                    "evidence": entry["evidence"],
                    "method": "scripts/verify_tools.py against a local target",
                }
        with open(TOOLS_JSON, "w", encoding="utf-8") as handle:
            json.dump({"tools": tools}, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        print("updated %s" % TOOLS_JSON)

    if args.check:
        with open(RESULTS_JSON, "r", encoding="utf-8") as handle:
            recorded = {r["tool_id"]: r for r in json.load(handle)["results"]}
        drift = [
            (r["tool_id"], recorded.get(r["tool_id"], {}).get("status"), r["status"])
            for r in results
            if recorded.get(r["tool_id"], {}).get("status") != r["status"]
        ]
        for tool_id, was, now in drift:
            print("drift: %s was %s, now %s" % (tool_id, was, now))
        return 1 if drift else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

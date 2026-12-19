"""
CATEGORY: Security Tool - WordPress Reconnaissance

WordPress Reconnaissance Tool
Version: 1.0.0

Capabilities:
1. Scan discovered WordPress plugins against a built‑in CVE database.
2. Enumerate existing WordPress usernames via author query enumeration.
3. Test the XML‑RPC endpoint for basic pingback functionality.

The tool prints a single JSON object with the following keys:
    tool        – name of the tool
    version     – tool version
    target      – target base URL
    status      – overall status (success / partial / error)
    technologies – detected technologies (e.g., WordPress version)
    findings    – list of discovered plugins with CVE matches
    results     – additional results (enumerated users, XML‑RPC test)

Usage:
    python wp_recon.py https://example.com
    python wp_recon.py https://example.com --self-test
"""

import argparse
import json
import re
import sys
import time
from urllib.parse import urljoin, urlparse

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

# The author walk sends one request per id through engine/replay.py; the rest of
# the recon is a handful of single requests and stays as it is.
BASE_DIR = _contract_os.path.dirname(_contract_os.path.dirname(
    _contract_os.path.dirname(_contract_os.path.abspath(__file__))))
if BASE_DIR not in _contract_sys.path:
    _contract_sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402

# ----------------------------------------------------------------------
# Simple built‑in CVE database (plugin_slug -> list of CVE identifiers)
# In a production environment this would be replaced by a live feed.
# ----------------------------------------------------------------------
CVE_DB = {
    "contact-form-7": ["CVE-2020-36326", "CVE-2021-39328"],
    "revslider": ["CVE-2020-11022", "CVE-2021-24284"],
    "wp-super-cache": ["CVE-2020-36326"],
    "elementor": ["CVE-2022-21661"],
}

USER_ENUM_LIMIT = 10  # Number of author IDs to probe


class WPRecon:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": "WPRecon/1.0 (+https://github.com/example/wp-recon)"}
        )
        self.findings = []
        self.enumerated_users = []
        self.xmlrpc_success = False
        self.wp_version = None
        self.failures = 0
        self.answered = 0

    # ------------------------------------------------------------------
    # Helper: safe GET request with error handling and throttling
    # ------------------------------------------------------------------
    def _get(self, url: str, **kwargs):
        try:
            resp = self.session.get(url, timeout=10, **kwargs)
            time.sleep(0.5)  # throttle
            resp.raise_for_status()
            self.answered += 1
            return resp
        except requests.RequestException:
            # A request that failed is not a page without the thing on it: the
            # count decides between "nothing found" and "nothing was read".
            self.failures += 1
            return None

    # ------------------------------------------------------------------
    # Detect WordPress version via meta generator tag
    # ------------------------------------------------------------------
    def detect_wp_version(self):
        resp = self._get(self.base_url)
        if not resp:
            return
        match = re.search(
            r'<meta name=["\']generator["\'] content=["\']WordPress\s+([\d\.]+)', resp.text,
            re.IGNORECASE,
        )
        if match:
            self.wp_version = match.group(1)

    # ------------------------------------------------------------------
    # Discover plugins by scanning HTML for /wp-content/plugins/ paths
    # ------------------------------------------------------------------
    def discover_plugins(self):
        resp = self._get(self.base_url)
        if not resp:
            return []
        plugins = set()
        for match in re.finditer(
            r'/wp-content/plugins/([^/]+)/', resp.text, re.IGNORECASE
        ):
            plugins.add(match.group(1).lower())
        return list(plugins)

    # ------------------------------------------------------------------
    # Check discovered plugins against the built‑in CVE database
    # ------------------------------------------------------------------
    def check_plugins_cve(self, plugins):
        for plugin in plugins:
            cves = CVE_DB.get(plugin, [])
            self.findings.append(
                {"plugin": plugin, "cve_ids": cves, "status": "vulnerable" if cves else "clean"}
            )

    # ------------------------------------------------------------------
    # Enumerate usernames via author ID enumeration
    # ------------------------------------------------------------------
    def _fetch_no_redirect(self, req):
        """This tool's transport for the author walk: the session's headers, no
        redirect followed, in the layer's response shape."""
        try:
            resp = self.session.get(req.get("url") or "", timeout=10,
                                    allow_redirects=False)
        except requests.RequestException as exc:
            return {"status": None, "length": 0, "body": "", "headers": {},
                    "content_type": "", "location": "", "elapsed_ms": 0,
                    "error": "%s: %s" % (type(exc).__name__, exc)}
        headers = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
        return {
            "status": resp.status_code,
            "length": len(resp.content or b""),
            "body": (resp.text or "")[:replay.BODY_LIMIT],
            "headers": headers,
            "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
            "location": headers.get("location") or "",
            "elapsed_ms": 0,
            "error": "",
        }

    def enumerate_users(self):
        run = replay.run(
            replay.request("GET", self.base_url, place={"in": "query", "name": "author"}),
            [str(author_id) for author_id in range(1, USER_ENUM_LIMIT + 1)],
            baseline=False,
            max_requests=USER_ENUM_LIMIT,
            delay=0.5,
            timeout=10,
            fetcher=self._fetch_no_redirect,
        )
        for attempt in run["attempts"]:
            answer = attempt["response"]
            if answer.get("error"):
                self.failures += 1
                continue
            self.answered += 1
            location = answer.get("location") or ""
            parsed = urlparse(location)
            if parsed.path.startswith("/author/"):
                username = parsed.path.split("/")[2].strip("/")
                self.enumerated_users.append(username)

    # ------------------------------------------------------------------
    # Test XML‑RPC endpoint with a pingback request
    # ------------------------------------------------------------------
    def test_xmlrpc(self):
        xmlrpc_url = urljoin(self.base_url + "/", "xmlrpc.php")
        payload = """<?xml version="1.0"?>
<methodCall>
  <methodName>pingback.ping</methodName>
  <params>
    <param><value><string>http://example.com/</string></value></param>
    <param><value><string>{url}</string></value></param>
  </params>
</methodCall>""".format(
            url=self.base_url
        )
        headers = {"Content-Type": "text/xml"}
        try:
            resp = self.session.post(xmlrpc_url, data=payload, headers=headers, timeout=10)
            time.sleep(0.5)
            if resp.status_code == 200 and b"faultCode" not in resp.content:
                self.xmlrpc_success = True
        except requests.RequestException:
            self.xmlrpc_success = False

    # ------------------------------------------------------------------
    # Run full reconnaissance workflow
    # ------------------------------------------------------------------
    def run(self):
        self.detect_wp_version()
        plugins = self.discover_plugins()
        self.check_plugins_cve(plugins)
        self.enumerate_users()
        self.test_xmlrpc()

    # ------------------------------------------------------------------
    # Produce final JSON output
    # ------------------------------------------------------------------
    def output(self, emit=True):
        findings = []
        for row in self.findings:
            cves = row.get('cve_ids') or []
            if not cves:
                continue
            findings.append(_contract.finding(
                title='WordPress plugin %s matches %d known CVE(s)' % (row['plugin'], len(cves)),
                severity='medium',
                kind='wordpress_vulnerable_plugin',
                detail='%s is in use on the site and the built-in CVE table lists %s for it'
                       % (row['plugin'], ', '.join(cves)),
                checked='found /wp-content/plugins/%s/ in the page and matched the built-in '
                        'CVE table' % row['plugin'],
                evidence_items=[_contract.evidence(
                    'page', row['plugin'], '/wp-content/plugins/%s/' % row['plugin'])],
                why_it_matters='A plugin with a published CVE is the usual way a WordPress '
                               'site gets taken over, and the page says which one is running.',
                remediation='Confirm the installed version and update or remove the plugin.',
            ))
        if self.enumerated_users:
            users, cut = _contract.cap_list(self.enumerated_users)
            findings.append(_contract.finding(
                title='Author enumeration reveals %d username(s)' % len(self.enumerated_users),
                severity='low',
                kind='wordpress_user_enumeration',
                detail='?author=N redirects to /author/<name>/ for %s'
                       % ', '.join(self.enumerated_users[:10]),
                checked='followed ?author=1..%d and read the redirect target' % USER_ENUM_LIMIT,
                evidence_items=[_contract.evidence(
                    'http', 'redirects', ', '.join(self.enumerated_users[:10]))],
                why_it_matters='Valid usernames halve the work of a password attack.',
                remediation='Turn off author archives or serve them without the login name.',
            ))
            self.enumerated_users = users
        if self.xmlrpc_success:
            findings.append(_contract.finding(
                title='xmlrpc.php answers a pingback call',
                severity='low',
                kind='wordpress_xmlrpc_enabled',
                detail='POST xmlrpc.php with pingback.ping answered 200 without a fault',
                checked='sent one pingback.ping call to xmlrpc.php',
                evidence_items=[_contract.evidence('http', 'xmlrpc.php', 'HTTP 200, no faultCode')],
                why_it_matters='xmlrpc.php is used for login brute force and for pingback '
                               'reflection against other hosts.',
                remediation='Block xmlrpc.php at the web server unless something needs it.',
            ))
        if self.wp_version:
            findings.append(_contract.finding(
                title='WordPress version is disclosed',
                severity='info',
                kind='wordpress_version_disclosed',
                detail='the generator meta tag says WordPress %s' % self.wp_version,
                checked='read the generator meta tag on %s' % self.base_url,
                evidence_items=[_contract.evidence(
                    'page', 'generator', 'WordPress %s' % self.wp_version)],
                why_it_matters='The version narrows which core exploits apply.',
                remediation='Remove the generator tag, and keep core updated.',
            ))

        results = {
            'wordpress_version': self.wp_version,
            'plugins': _contract.cap_list(self.findings)[0],
            'enumerated_users': self.enumerated_users,
            'xmlrpc_accessible': self.xmlrpc_success,
            'requests_answered': self.answered,
            'requests_failed': self.failures,
        }
        if not self.answered:
            payload = _contract.not_checked(
                tool='wprecon', target=self.base_url,
                reason='no request to %s answered (%d failed)' % (self.base_url, self.failures),
                check='request', results=results)
        else:
            diagnostics = []
            if self.failures:
                diagnostics.append({
                    'check': 'request',
                    'message': '%d request(s) to %s failed, so those paths were not read'
                               % (self.failures, self.base_url),
                })
            note = '%d request(s) answered, %d failed; %d plugin(s), %d user(s), xmlrpc %s' % (
                self.answered, self.failures, len(self.findings),
                len(self.enumerated_users), self.xmlrpc_success)
            payload = _contract.report(
                tool='wprecon', target=self.base_url, status='completed',
                summary=_contract.summary_line(self.base_url, findings, note, diagnostics),
                findings=findings, results=results, diagnostics=diagnostics)
        if emit:
            _contract.emit(payload)
        return payload


class _FakeResponse:
    def __init__(self, text='', status_code=200, headers=None):
        self.text = text
        self.status_code = status_code
        self.headers = headers or {}
        self.content = text.encode()

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.RequestException('HTTP %s' % self.status_code)


class _StubSession:
    def __init__(self, pages):
        self.pages = pages
        self.headers = {}

    def get(self, url, **kwargs):
        if url not in self.pages:
            raise requests.RequestException('no stub page for %s' % url)
        return self.pages[url]

    def post(self, url, **kwargs):
        raise requests.RequestException('no stub endpoint for %s' % url)


def self_test():
    """Runs against a local stub: no traffic leaves the machine."""
    base = 'http://127.0.0.1:1'
    page = _FakeResponse(
        '<meta name="generator" content="WordPress 6.4.2">'
        '<link href="/wp-content/plugins/revslider/public.js">'
        '<link href="/wp-content/plugins/akismet/a.css">')
    redirect = _FakeResponse('', 301, {'Location': base + '/author/admin/'})
    scanner = WPRecon(base)
    pages = {base: page, base + '/': page, base + '/?author=1': redirect}
    # A stub session, not a stubbed _get: the real request path runs, so the
    # answer counter that decides between "nothing found" and "nothing read" is
    # exercised too.
    scanner.session = _StubSession(pages)
    scanner.test_xmlrpc = lambda: None
    scanner.run()
    payload = scanner.output(emit=False)
    kinds = [f['kind'] for f in payload['findings']]
    checks = {
        'vulnerable plugin reported': 'wordpress_vulnerable_plugin' in kinds,
        'clean plugin not reported': 'akismet' not in json.dumps(payload['findings']),
        'username reported': 'wordpress_user_enumeration' in kinds,
        'version reported': 'wordpress_version_disclosed' in kinds,
    }
    dead = WPRecon('http://127.0.0.1:1')
    dead.session = _StubSession({})
    dead.test_xmlrpc = lambda: None
    dead.run()
    checks['a dead site is not a clean site'] = dead.output(emit=False)['status'] == 'not_checked'
    ok = all(checks.values())
    print(json.dumps({'self_test': 'ok' if ok else 'failed', 'checks': checks}))
    sys.exit(0 if ok else 1)


def main():
    parser = argparse.ArgumentParser(description="WordPress Reconnaissance Tool")
    parser.add_argument("target", nargs="?", help="Base URL of the WordPress site")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run internal self‑test and exit",
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if not args.target:
        parser.error("the following arguments are required: target")

    # Basic URL validation
    parsed = urlparse(args.target)
    if not parsed.scheme or not parsed.netloc:
        parser.error("target must be a valid URL (including http/https)")

    scanner = WPRecon(args.target)
    scanner.run()
    scanner.output()


if __name__ == "__main__":
    main()
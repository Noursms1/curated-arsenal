# CATEGORY: Crypto
import argparse
import os
import re
import json
import sys
import time
import requests
import tempfile
import shutil

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

TOOL_NAME = "hardcoded-key-scanner"
VERSION = "1.0.0"

HEX_KEY_REGEX = re.compile(r'\b0x[0-9a-fA-F]{32,}\b')
HEX_ONLY_REGEX = re.compile(r'\b[0-9a-fA-F]{32,}\b')
BASE64_REGEX = re.compile(r'\b(?:[A-Za-z0-9+/]{4}){8,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b')
# An underscore is a word character, so \b never matched GITHUB_TOKEN or
# AWS_SECRET_ACCESS_KEY - the names secrets actually have. The boundaries here
# treat an underscore as a separator, which is what it is in an env var.
COMMON_KEY_NAMES = re.compile(
    r'(?:^|[_\W])(API_KEY|SECRET|TOKEN|PRIVATE_KEY|PUBLIC_KEY|PASS|PASSWORD)(?:$|[_\W])',
    re.IGNORECASE,
)

def mask(value):
    """A key found in a file is still a secret: the report shows enough to find
    it and not enough to use it."""
    text = str(value or "")
    if len(text) <= 10:
        return text[:2] + "..." if text else ""
    return "%s...%s" % (text[:4], text[-4:])


def find_keys_in_text(text):
    findings = []
    for pattern, label in [
        (HEX_KEY_REGEX, "hex_key"),
        (HEX_ONLY_REGEX, "hex_key"),
        (BASE64_REGEX, "base64_key")
    ]:
        for match in pattern.finditer(text):
            findings.append({"type": label, "value": match.group()})
    return findings

def scan_file(path):
    findings = []
    try:
        with open(path, 'r', errors='ignore') as f:
            content = f.read()
            findings.extend(find_keys_in_text(content))
    except Exception:
        pass
    return findings

def scan_directory(root_path):
    findings = []
    for dirpath, _, filenames in os.walk(root_path):
        for filename in filenames:
            file_path = os.path.join(dirpath, filename)
            findings.extend(scan_file(file_path))
    return findings

URL_ERRORS = []


def scan_url(url):
    findings = []
    try:
        resp = requests.get(url, timeout=10)
        time.sleep(0.5)
        if resp.status_code == 200:
            findings.extend(find_keys_in_text(resp.text))
        else:
            # A page that refused to load is not a page with no keys in it.
            URL_ERRORS.append({"check": "url", "message": "%s answered HTTP %d"
                                                      % (url, resp.status_code)})
    except Exception as exc:
        URL_ERRORS.append({"check": "url", "message": "%s: %s" % (url, exc)})
    return findings

def scan_env():
    findings = []
    for key, value in os.environ.items():
        if COMMON_KEY_NAMES.search(key):
            if HEX_KEY_REGEX.search(value) or HEX_ONLY_REGEX.search(value) or BASE64_REGEX.search(value):
                findings.append({"type": "env_key", "env_var": key, "value": value})
    return findings

def run_self_test():
    test_results = {"status": "passed", "details": []}
    temp_dir = tempfile.mkdtemp()
    try:
        # Create a file with a hardcoded key
        test_file_path = os.path.join(temp_dir, "test.py")
        # The fixtures have to be long enough for the patterns they are meant to
        # match: the old base64 value was 24 characters and the pattern wants 32,
        # so the file and env checks failed for a reason that was not the tool.
        import base64

        long_key = base64.b64encode(b"0123456789abcdef0123456789abcdefghij").decode()
        with open(test_file_path, "w") as f:
            f.write('API_KEY = "0x1234567890abcdef1234567890abcdef"\n')
            f.write('secret = "%s"  # base64\n' % long_key)
        file_findings = scan_file(test_file_path)
        if len(file_findings) >= 2:
            test_results["details"].append("File scan detection passed")
        else:
            test_results["status"] = "failed"
            test_results["details"].append("File scan detection failed")

        # A local server, not httpbin.org: a self-test that needs the internet
        # fails for the wrong reason.
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"key": "0xabcdef1234567890abcdef1234567890"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url_findings = scan_url("http://127.0.0.1:%d/anything?key=x" % server.server_port)
        finally:
            server.shutdown()
            server.server_close()
        if any(f["type"] == "hex_key" for f in url_findings):
            test_results["details"].append("URL scan detection passed")
        else:
            test_results["status"] = "failed"
            test_results["details"].append("URL scan detection failed")

        # Set an env var with a key
        os.environ["TEST_SECRET"] = long_key  # base64
        env_findings = scan_env()
        if any(f["type"] == "env_key" for f in env_findings):
            test_results["details"].append("Env scan detection passed")
        else:
            test_results["status"] = "failed"
            test_results["details"].append("Env scan detection failed")
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    return test_results

def main():
    parser = argparse.ArgumentParser(description="Detect hardcoded cryptographic keys.")
    parser.add_argument("target", nargs="?", help="File, directory, or URL to scan")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑tests")
    args = parser.parse_args()

    output = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": args.target if args.target else "",
        "status": "success",
        "findings": [],
        "results": {}
    }

    if args.self_test:
        test_res = run_self_test()
        passed = test_res["status"] == "passed"
        # A failed self-test is the tool's own failure, so it goes to diagnostics
        # instead of a status string the adapter cannot read.
        payload = _contract.report(
            tool=TOOL_NAME,
            target=None,
            status="self-test passed" if passed else "self-test failed",
            summary="Self-test %s: %s" % ("passed" if passed else "failed",
                                          "; ".join(test_res["details"])),
            findings=[],
            results=test_res,
            diagnostics=[] if passed else [{"check": "self_test",
                                            "message": "; ".join(test_res["details"])}],
            error=None if passed else "the self-test did not detect its own fixtures",
        )
        _contract.emit(payload, 0 if passed else 1)

    if not args.target:
        _contract.emit(_contract.not_checked(
            tool=TOOL_NAME, target=None, reason="no file, directory or URL was given",
            check="input"))

    all_findings = []

    # Capability 1: Scan directory or file
    if os.path.isdir(args.target):
        all_findings.extend(scan_directory(args.target))
    elif os.path.isfile(args.target):
        all_findings.extend(scan_file(args.target))
    else:
        # Capability 2: Scan URL
        all_findings.extend(scan_url(args.target))

    # Capability 3: Scan environment variables
    all_findings.extend(scan_env())

    # The values used to be printed in full, and the list went out with no title
    # and no severity, so a live API key read as an info-level nothing.
    described = []
    for item in all_findings:
        kind = item.get("type") or "key"
        where = item.get("env_var") or item.get("file") or args.target
        value = item.get("value") or ""
        described.append(_contract.finding(
            title="Hardcoded %s in %s" % (kind.replace("_", " "), where),
            severity="high",
            kind=kind,
            detail="a %s value was found: %s" % (kind.replace("_", " "), mask(value)),
            checked="read %s and matched the key patterns" % where,
            evidence_items=[_contract.evidence(
                "source", str(where),
                "value %s (masked)" % mask(value))],
            why_it_matters="A key in the source is a key in every copy of the source, "
                           "and in every log that prints it.",
            remediation="Rotate the key and load it from the environment or a secret store.",
        ))
    payload = _contract.report(
        tool=TOOL_NAME,
        target=args.target,
        status="completed",
        summary="%s: %d hardcoded key(s) found; values are masked."
                % (args.target, len(described)),
        findings=described,
        results={"total_findings": len(described),
                 "by_type": {kind: sum(1 for f in described if f["kind"] == kind)
                             for kind in sorted({f["kind"] for f in described})}},
        diagnostics=list(URL_ERRORS),
        extra={"version": VERSION},
    )
    _contract.emit(payload)

if __name__ == "__main__":
    main()
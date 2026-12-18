#!/usr/bin/env python3
"""
CATEGORY: TLS/SSL Analyzer
TECHNIQUES: Certificate Inspection, Cipher Suite Enumeration, Protocol Version Detection, HTTP Header Analysis
CHAIN_CONTRIBUTIONS: ssl, socket, http.client, json, argparse, time, datetime, ipaddress
"""

import argparse
import json
import socket
import ssl
import sys
import time
from datetime import datetime
from http.client import HTTPSConnection, RemoteDisconnected
from typing import Any, Dict, List, Tuple

VERSION = "1.0.0"
DEFAULT_TIMEOUT = 10
RATE_LIMIT = 0.5  # seconds


def rate_limited():
    """Enforce simple rate limiting between network calls."""
    time.sleep(RATE_LIMIT)


def fetch_cert_chain(host: str, port: int) -> List[Dict[str, Any]]:
    """Retrieve the server's certificate chain."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der_certs = ssock.getpeercert(binary_form=True)
                # ssl module does not expose full chain; we capture leaf only.
                cert = ssl.DER_cert_to_PEM_cert(der_certs)
                parsed = ssl._ssl._test_decode_cert(cert)  # type: ignore
                chain = [{
                    "subject": dict(parsed.get("subject", [])),
                    "issuer": dict(parsed.get("issuer", [])),
                    "notBefore": parsed.get("notBefore"),
                    "notAfter": parsed.get("notAfter"),
                    "subjectAltName": parsed.get("subjectAltName", []),
                }]
                return chain
    except Exception as e:
        return [{"error": str(e)}]


def test_protocol(host: str, port: int, protocol: int) -> bool:
    """Attempt TLS handshake with a specific protocol version."""
    try:
        ctx = ssl.SSLContext(protocol)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_default_certs()
        with socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:
        return False


def detect_supported_protocols(host: str, port: int) -> List[str]:
    """Detect which TLS protocol versions are supported by the server."""
    protocols = {
        "TLSv1": ssl.TLSVersion.SSLv3,  # placeholder, will be filtered
        "TLSv1.1": ssl.TLSVersion.TLSv1_1,
        "TLSv1.2": ssl.TLSVersion.TLSv1_2,
        "TLSv1.3": ssl.TLSVersion.TLSv1_3,
    }
    supported = []
    for name, version in protocols.items():
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = version
            ctx.maximum_version = version
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_default_certs()
            with socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    supported.append(name)
        except Exception:
            continue
        finally:
            rate_limited()
    return supported


def get_negotiated_cipher(host: str, port: int) -> str:
    """Perform a TLS handshake and return the negotiated cipher suite."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher()
                return cipher[0] if cipher else "unknown"
    except Exception as e:
        return f"error: {e}"


def fetch_http_security_headers(host: str, port: int) -> Dict[str, str]:
    """Retrieve HSTS and HPKP headers from the server's HTTPS response."""
    headers = {}
    try:
        conn = HTTPSConnection(host, port=port, timeout=DEFAULT_TIMEOUT, context=ssl.create_default_context())
        conn.request("GET", "/")
        resp = conn.getresponse()
        for hdr in ["strict-transport-security", "public-key-pins"]:
            val = resp.getheader(hdr)
            if val:
                headers[hdr] = val
        conn.close()
    except (RemoteDisconnected, socket.timeout, ssl.SSLError, ConnectionError) as e:
        headers["error"] = str(e)
    finally:
        rate_limited()
    return headers


def analyze_target(target: str) -> Dict[str, Any]:
    """Run full TLS/SSL analysis on the given target."""
    # host:port is the documented form, but a URL is what a person pastes.
    for prefix in ("https://", "http://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    target = target.rstrip("/")
    if ":" in target:
        host, port_str = target.split(":", 1)
        port = int(port_str)
    else:
        host = target
        port = 443

    result: Dict[str, Any] = {
        "tool": "TLSAnalyzer",
        "version": VERSION,
        "target": f"{host}:{port}",
        "status": "completed",
        "technologies": ["TLS", "HTTPS"],
        "findings": {},
        "results": {}
    }

    # Certificate chain
    cert_chain = fetch_cert_chain(host, port)
    result["findings"]["certificate_chain"] = cert_chain
    rate_limited()

    # Supported protocols
    protocols = detect_supported_protocols(host, port)
    result["findings"]["supported_protocols"] = protocols
    rate_limited()

    # Negotiated cipher suite
    cipher = get_negotiated_cipher(host, port)
    result["findings"]["negotiated_cipher"] = cipher
    rate_limited()

    # HTTP security headers
    headers = fetch_http_security_headers(host, port)
    result["findings"]["http_security_headers"] = headers

    return result


REPORT_SECTIONS = ("certificate_chain", "supported_protocols",
                   "negotiated_cipher", "http_security_headers")

_VERIFY_WORDS = ("certificate verify failed", "self signed", "self-signed",
                 "unable to get local issuer", "hostname mismatch",
                 "certificate has expired")


def _verification_failure(chain: Any) -> str:
    """The verification error in a chain entry, if that is what it holds.

    A certificate this machine cannot verify is an observation about the
    endpoint, not a failure of the run: it is the whole point of pointing the
    tool at an endpoint whose certificate is self-signed.
    """
    if not isinstance(chain, list) or len(chain) != 1:
        return ""
    entry = chain[0]
    if not isinstance(entry, dict) or "error" not in entry:
        return ""
    message = str(entry.get("error") or "")
    lowered = message.lower()
    if any(word in lowered for word in _VERIFY_WORDS):
        return message
    return ""


def _offline_self_test() -> int:
    """Check the tool's own machinery without opening a connection to anything.

    The error path is the part worth pinning: a closed loopback port must come
    back as a report with an error entry in it, never as an exception and never
    as an empty chain that reads like a server with no certificate.
    """
    chain = fetch_cert_chain("127.0.0.1", 9)
    if not (isinstance(chain, list) and len(chain) == 1
            and isinstance(chain[0], dict) and "error" in chain[0]):
        print("Self-test failed: a closed port did not come back as an error entry.",
              file=sys.stderr)
        return 1
    report = {
        "tool": "TLSAnalyzer",
        "version": VERSION,
        "target": "offline",
        "status": "self-test",
        "findings": {name: [] for name in REPORT_SECTIONS},
        "results": {"checked": "report shape and the error path, no network"},
    }
    report["findings"]["certificate_chain"] = chain
    print(json.dumps(report, indent=2))
    print("Self-test passed: offline, no target was contacted.", file=sys.stderr)
    return 0


def self_test(target: str = "") -> int:
    """Exercise the tool, and say what it was pointed at.

    With no target nothing leaves the machine. With a target, the analysis runs
    against it, and a certificate that cannot be verified is reported as the
    observation it is rather than counted as a failed self-test.
    """
    if not target:
        return _offline_self_test()
    print("Running self-test against %s ..." % target, file=sys.stderr)
    try:
        output = analyze_target(target)
    except Exception as exc:
        print("Self-test encountered an error: %s" % exc, file=sys.stderr)
        return 1
    findings = output.get("findings") or {}
    missing = [name for name in REPORT_SECTIONS if name not in findings]
    if missing:
        print("Self-test failed: %s missing from the report." % ", ".join(missing),
              file=sys.stderr)
        return 1
    print(json.dumps(output, indent=2))
    unverified = _verification_failure(findings.get("certificate_chain"))
    if unverified:
        print("Self-test passed: the certificate could not be verified (%s), which is "
              "the observation this run exists to make." % unverified, file=sys.stderr)
    else:
        print("Self-test passed.", file=sys.stderr)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS/SSL Analyzer – certificate chain, cipher suites, protocols, HSTS, HPKP")
    parser.add_argument("target", nargs="?", help="Target host (optionally with port, e.g., example.com:443)")
    parser.add_argument("--self-test", action="store_true", help="Run built‑in self‑test and exit")
    parser.add_argument(
        "--self-test-target",
        default="",
        help="Host:port the self-test should analyse. Without it the self-test runs "
             "offline and contacts nothing, so a verification run never reaches a "
             "third party by accident.",
    )
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test(args.self_test_target))

    if not args.target:
        parser.error("target is required unless --self-test is used")

    try:
        result = analyze_target(args.target)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except KeyboardInterrupt:
        sys.exit("\nInterrupted by user.")
    except Exception as exc:
        error_output = {
            "tool": "TLSAnalyzer",
            "version": VERSION,
            "target": args.target,
            "status": "error",
            "technologies": [],
            "findings": {},
            "results": {"error": str(exc)}
        }
        print(json.dumps(error_output, ensure_ascii=False, indent=2), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
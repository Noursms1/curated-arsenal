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

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402
import _tls

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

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


def detect_supported_protocols(host: str, port: int):
    """Which protocol versions the server speaks, and which it did not answer for.

    Returns (supported, unverified). The second list holds the versions whose
    handshake was refused by this machine's trust store rather than by the
    server: those are not "unsupported", and reporting them as unsupported is
    how a self-signed endpoint hides a weak protocol behind its certificate.
    """
    protocols = {
        # TLS 1.0 was probed as SSLv3, which no server has offered in twenty
        # years: a TLS 1.0-only endpoint therefore reported no protocols at all
        # and the weakness was invisible.
        "TLSv1": ssl.TLSVersion.TLSv1,
        "TLSv1.1": ssl.TLSVersion.TLSv1_1,
        "TLSv1.2": ssl.TLSVersion.TLSv1_2,
        "TLSv1.3": ssl.TLSVersion.TLSv1_3,
    }
    supported = []
    unverified = []
    for name, version in protocols.items():
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = version
            ctx.maximum_version = version
            # This probe asks which versions the server will speak, not whether
            # its certificate is trusted. It still verifies by default, and the
            # operator who is probing an endpoint behind a self-signed
            # certificate turns that off with --allow-insecure-tls; either way
            # a handshake the trust store refused is recorded, not counted as a
            # version the server does not offer. The chain check answers trust
            # separately.
            _tls.apply(ctx)
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            except ssl.SSLError:
                pass
            with socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    supported.append(name)
        except ssl.SSLCertVerificationError:
            unverified.append(name)
            continue
        except Exception:
            continue
        finally:
            rate_limited()
    return supported, unverified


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

    checks: Dict[str, Any] = {}

    # Certificate chain
    checks["certificate_chain"] = fetch_cert_chain(host, port)
    rate_limited()

    # Supported protocols
    supported, protocols_unverified = detect_supported_protocols(host, port)
    checks["supported_protocols"] = supported
    if protocols_unverified:
        checks["protocols_not_checked"] = protocols_unverified
    rate_limited()

    # Negotiated cipher suite
    checks["negotiated_cipher"] = get_negotiated_cipher(host, port)
    rate_limited()

    # HTTP security headers
    checks["http_security_headers"] = fetch_http_security_headers(host, port)

    # The grouped view is what a reader wants: it says which check said what. It
    # is also a shape the findings adapter cannot read, because it looks for a
    # list of entries and this is an object. So each observed problem is also
    # flattened into `findings`, and the grouped view stays in `checks`.
    result["checks"] = checks
    result["findings"] = _flatten(result["target"], checks)
    result["diagnostics"] = _diagnostics(checks)
    result["summary"] = _summary(result["target"], result["findings"],
                                 result["diagnostics"])
    if result["diagnostics"] and not result["findings"]:
        result["status"] = "not_checked"
        result["error"] = result["diagnostics"][0]["message"]
    return result


DEPRECATED_PROTOCOLS = ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")


def _flatten(target: str, checks: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every observed problem as one finding, with the check it came from."""
    findings: List[Dict[str, Any]] = []

    for protocol in checks.get("supported_protocols") or []:
        if protocol in DEPRECATED_PROTOCOLS:
            findings.append({
                "title": "%s is offered" % protocol,
                "severity": "medium",
                "confidence": "firm",
                "kind": "deprecated_tls_protocol",
                "detail": "%s completed a handshake against %s" % (protocol, target),
                "checked": "offered each protocol version in turn and read the handshake",
                "evidence": [{"kind": "response", "label": "protocols offered",
                              "excerpt": ", ".join(checks.get("supported_protocols") or [])}],
                "why_it_matters": ("A deprecated protocol version has known weaknesses that "
                                   "no cipher choice repairs."),
                "remediation": "Disable %s at the endpoint." % protocol,
            })

    headers = checks.get("http_security_headers") or {}
    if isinstance(headers, dict) and "error" not in headers:
        if "strict-transport-security" not in headers:
            findings.append({
                "title": "Strict-Transport-Security is not set",
                "severity": "low",
                "confidence": "firm",
                "kind": "missing_hsts",
                "detail": "the HTTPS response carried no HSTS header",
                "checked": "read the response headers over HTTPS",
                "evidence": [{"kind": "response", "label": "headers present",
                              "excerpt": ", ".join(sorted(headers)) or "neither of the two read"}],
                "why_it_matters": ("Without HSTS the browser will accept a plain HTTP "
                                   "request for this host on the next visit."),
                "remediation": "Send Strict-Transport-Security with a max-age you can keep.",
            })
    return findings


def _diagnostics(checks: Dict[str, Any]) -> List[Dict[str, str]]:
    """The checks that could not be made, and why. Never a finding."""
    out: List[Dict[str, str]] = []
    chain = checks.get("certificate_chain")
    unverified = _verification_failure(chain)
    if unverified:
        out.append({"check": "certificate_chain",
                    "message": "the certificate could not be verified: %s" % unverified})
    elif isinstance(chain, list) and chain and isinstance(chain[0], dict) \
            and "error" in chain[0]:
        out.append({"check": "certificate_chain",
                    "message": str(chain[0]["error"])})
    protocols = checks.get("protocols_not_checked")
    if protocols:
        out.append({"check": "supported_protocols",
                    "message": ("protocol support not established for %s: the handshake was "
                                "refused by this machine's trust store, not by the server "
                                "(pass --allow-insecure-tls to probe them anyway)"
                                % ", ".join(protocols))})
    cipher = checks.get("negotiated_cipher")
    if isinstance(cipher, str) and cipher.startswith("error"):
        out.append({"check": "negotiated_cipher", "message": cipher})
    headers = checks.get("http_security_headers") or {}
    if isinstance(headers, dict) and headers.get("error"):
        out.append({"check": "http_security_headers", "message": str(headers["error"])})
    return out


def _summary(target: str, findings: List[Dict[str, Any]],
             diagnostics: List[Dict[str, str]]) -> str:
    if not findings and diagnostics:
        return ("Not checked: nothing could be read from %s (%s)."
                % (target, diagnostics[0]["message"]))
    if findings:
        return ("%s: %d finding(s), %d check(s) that could not complete."
                % (target, len(findings), len(diagnostics)))
    return ("%s answered: no deprecated protocol and no missing HSTS; %d check(s) could not "
            "complete." % (target, len(diagnostics)))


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
        "summary": "Self-test passed: offline, no target was contacted.",
        "findings": [],
        "diagnostics": [{"check": "certificate_chain", "message": str(chain[0]["error"])}],
        "checks": {name: [] for name in REPORT_SECTIONS},
        "results": {"checked": "report shape and the error path, no network"},
    }
    report["checks"]["certificate_chain"] = chain
    print(json.dumps(_contract.add_requests_sent(report), indent=2))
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
    checks = output.get("checks") or {}
    missing = [name for name in REPORT_SECTIONS if name not in checks]
    if missing:
        print("Self-test failed: %s missing from the report." % ", ".join(missing),
              file=sys.stderr)
        return 1
    print(json.dumps(_contract.add_requests_sent(output), indent=2))
    unverified = _verification_failure(checks.get("certificate_chain"))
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
    parser.add_argument("--allow-insecure-tls", "-k", action="store_true",
                       help="do not verify the target's certificate (self-signed staging hosts)")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test(args.self_test_target))

    if not args.target:
        parser.error("target is required unless --self-test is used")

    try:
        result = analyze_target(args.target)
        print(json.dumps(_contract.add_requests_sent(result), ensure_ascii=False, indent=2))
        sys.exit(0 if result.get("status") == "completed" else 1)
    except KeyboardInterrupt:
        sys.exit("\nInterrupted by user.")
    except Exception as exc:
        error_output = {
            "tool": "TLSAnalyzer",
            "version": VERSION,
            "target": args.target,
            "status": "not_checked",
            "summary": "Not checked: %s could not be analysed (%s)." % (args.target, exc),
            "technologies": [],
            "error": str(exc),
            "findings": [],
            "diagnostics": [{"check": "analysis", "message": str(exc)}],
            "checks": {},
            "results": {}
        }
        print(json.dumps(error_output, ensure_ascii=False, indent=2), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
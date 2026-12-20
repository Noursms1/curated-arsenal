#!/usr/bin/env python3
"""The control for the TLS analyser: a weak endpoint and a strong one, both ours.

    python3 scripts/tls_control.py

A self-signed certificate cannot prove this tool: it refuses an untrusted chain,
so the weak configuration behind it stays invisible. The control therefore
builds a throwaway CA, signs a certificate for 127.0.0.1 with it, and exports
`SSL_CERT_FILE` for the analyser only, so the chain verifies while the protocol
stays deliberately weak.

Two servers: one that speaks TLS 1.0 only (the weakness must be found) and one
that speaks TLS 1.2 and 1.3 (the same tool must not call it weak).
"""
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts", "tls_ssl_analyzer_cert_chain_cipher_suite.py")


def _openssl(*args, cwd):
    return subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True)


def make_ca(directory):
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca.key", "-out", "ca.pem",
             "-days", "2", "-nodes", "-subj", "/CN=arsenal-control-ca", cwd=directory)
    _openssl("req", "-newkey", "rsa:2048", "-keyout", "server.key", "-out", "server.csr",
             "-nodes", "-subj", "/CN=127.0.0.1", cwd=directory)
    with open(os.path.join(directory, "ext.cnf"), "w", encoding="utf-8") as handle:
        handle.write("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    _openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
             "-CAcreateserial", "-out", "server.crt", "-days", "2", "-extfile", "ext.cnf",
             cwd=directory)
    return os.path.join(directory, "ca.pem")


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_server(directory, weak):
    port = _free_port()
    args = ["openssl", "s_server", "-accept", str(port), "-cert", "server.crt",
            "-key", "server.key", "-www", "-quiet"]
    if weak:
        args += ["-tls1", "-cipher", "DEFAULT@SECLEVEL=0"]
    process = subprocess.Popen(args, cwd=directory, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    for _ in range(40):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return process, port
        except OSError:
            time.sleep(0.1)
    process.terminate()
    raise RuntimeError("the control server did not start")


def analyse(port, ca):
    env = dict(os.environ, SSL_CERT_FILE=ca)
    done = subprocess.run([sys.executable, TOOL, "https://127.0.0.1:%d/" % port],
                          capture_output=True, text=True, timeout=180, cwd=ROOT, env=env)
    text = done.stdout + done.stderr
    start = text.find("{")
    payload, _ = json.JSONDecoder().raw_decode(text[start:])
    checks = payload.get("checks", {})
    return {
        "status": payload.get("status"),
        "protocols": checks.get("supported_protocols") or [],
        "findings": [str(item.get("title") or item.get("type")) for item in payload.get("findings", [])],
    }


def control():
    if not shutil.which("openssl"):
        return {"control": "cannot_determine", "reason": "openssl is not installed"}
    with tempfile.TemporaryDirectory() as directory:
        ca = make_ca(directory)
        weak_process, weak_port = start_server(directory, weak=True)
        strong_process, strong_port = start_server(directory, weak=False)
        try:
            weak = analyse(weak_port, ca)
            strong = analyse(strong_port, ca)
        finally:
            weak_process.terminate()
            strong_process.terminate()
    weak_ok = "TLSv1" in weak["protocols"] and any("TLSv1" in title for title in weak["findings"])
    strong_ok = "TLSv1" not in strong["protocols"] and not any(
        "TLSv1" in title for title in strong["findings"])
    return {
        "control": "ok" if weak_ok and strong_ok else "failed",
        "weak": weak,
        "strong": strong,
    }


def main():
    result = control()
    print(json.dumps(result, indent=1))
    return 0 if result.get("control") == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())

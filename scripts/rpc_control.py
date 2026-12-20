#!/usr/bin/env python3
"""A JSON-RPC endpoint that answers two calls with known values.

    python3 scripts/rpc_control.py

The ERC-20 readers and the contract checker need a chain to talk to. This is not
a chain: it answers `eth_call` with a 32-byte word we choose and `eth_getCode`
with bytecode or nothing, which is exactly the pair each check has to tell apart -
an unlimited allowance from a zero one, a contract from an address that holds no
code. It proves the parsing and the verdict, not the chain.
"""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKER = os.path.join(ROOT, "data", "scripts", "erc20_allowance_checker.py")

TOKEN = "0x" + "11" * 20
OWNER = "0x" + "22" * 20
SPENDER = "0x" + "33" * 20
UNLIMITED = "0x" + "f" * 64
ZERO = "0x" + "0" * 64


class Handler(BaseHTTPRequestHandler):
    allowance = UNLIMITED
    code = "0x6080"

    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        request = json.loads(self.rfile.read(length) or b"{}")
        method = request.get("method")
        if method == "eth_call":
            result = Handler.allowance
        elif method == "eth_getCode":
            result = Handler.code
        elif method == "eth_blockNumber":
            result = "0x1"
        elif method in ("eth_chainId", "net_version"):
            result = "0x1"
        else:
            result = "0x0"
        body = json.dumps({"jsonrpc": "2.0", "id": request.get("id"), "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _run(url):
    done = subprocess.run([sys.executable, CHECKER, url, TOKEN, OWNER, SPENDER],
                          capture_output=True, text=True, timeout=90, cwd=ROOT)
    text = done.stdout + done.stderr
    start = text.find("{")
    payload = json.JSONDecoder().raw_decode(text[start:])[0] if start >= 0 else {}
    return {"status": payload.get("status"),
            "findings": [str(item.get("title")) for item in payload.get("findings", [])]}


def control():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        Handler.allowance = UNLIMITED
        unlimited = _run(url)
        Handler.allowance = ZERO
        zero = _run(url)
    finally:
        server.shutdown()
        server.server_close()
    ok = bool(unlimited["findings"]) and not zero["findings"]
    return {"control": "ok" if ok else "failed",
            "note": "answers eth_call and eth_getCode with chosen values; not a chain",
            "unlimited": unlimited, "zero": zero}


def main():
    print(json.dumps(control(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

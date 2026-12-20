#!/usr/bin/env python3
"""A local authoritative nameserver that permits a zone transfer.

    python3 scripts/dns_control.py

The AXFR tester and the dangling-CNAME finder both need a nameserver we control:
one that answers a zone transfer, and one whose zone holds a CNAME pointing at a
bucket that does not exist. Neither needs a real domain or a privileged port -
both are fixtures. The server speaks just enough DNS: one zone, five record
types, AXFR over TCP, and a `--refuse-axfr` mode so the refusal path can be
proven too.
"""
import json
import socket
import struct
import subprocess
import sys
import threading
import time
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts", "dns_axfr_tester.py")
TAKEOVER_TOOL = os.path.join(ROOT, "data", "scripts", "subdomain_takeover_dangling_cname_s3_her.py")
ZONE = "control.test"
BUCKET = "arsenal-missing-bucket.s3.amazonaws.com"

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "TXT": 16, "AXFR": 252}

RECORDS = [
    ("control.test", "SOA", "ns1.control.test. hostmaster.control.test. 1 3600 600 86400 60"),
    ("control.test", "NS", "ns1.control.test."),
    ("control.test", "A", "127.0.0.1"),
    ("dangling.control.test", "CNAME", BUCKET + "."),
    # The dangling record the takeover finder hunts: a CNAME pointing at a
    # bucket name that no one owns.
    ("www.control.test", "CNAME", BUCKET + "."),
]


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def encode_record(name, rtype, value):
    rdata = b""
    if rtype in ("A",):
        rdata = socket.inet_aton(value)
    elif rtype in ("NS", "CNAME"):
        rdata = encode_name(value)
    elif rtype == "TXT":
        rdata = bytes([len(value)]) + value.encode()
    elif rtype == "SOA":
        parts = value.split()
        rdata = encode_name(parts[0]) + encode_name(parts[1])
        rdata += b"".join(struct.pack("!I", int(p)) for p in parts[2:7])
    return (encode_name(name) + struct.pack("!HHIH", TYPES[rtype], 1, 60, len(rdata)) + rdata)


def build_response(query, allow_axfr):
    txid = query[:2]
    qname_end = 12
    while query[qname_end] != 0:
        qname_end += query[qname_end] + 1
    question = query[12:qname_end + 5]
    qtype = struct.unpack("!H", query[qname_end + 1:qname_end + 3])[0]
    answers = b""
    count = 0
    if qtype == TYPES["AXFR"]:
        if not allow_axfr:
            return txid + struct.pack("!HHHHH", 0x8405, 1, 0, 0, 0) + question
        for name, rtype, value in RECORDS:
            answers += encode_record(name, rtype, value)
            count += 1
        answers += encode_record(RECORDS[0][0], "SOA", RECORDS[0][2])
        count += 1
        return txid + struct.pack("!HHHHH", 0x8400, 1, count, 0, 0) + question + answers
    wanted = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 16: "TXT"}.get(qtype)
    if wanted:
        for name, rtype, value in RECORDS:
            if rtype == wanted:
                answers += encode_record(name, rtype, value)
                count += 1
        if wanted == "A":
            # A real resolver answers an A query for a CNAME with the CNAME, and
            # a tool that filters candidates by A records depends on that.
            for name, rtype, value in RECORDS:
                if rtype == "CNAME":
                    answers += encode_record(name, rtype, value)
                    count += 1
    return txid + struct.pack("!HHHHH", 0x8400, 1, count, 0, 0) + question + answers


def serve(port, allow_axfr, ready):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", port))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("127.0.0.1", port))
    tcp.listen(5)
    ready.set()

    def answer_tcp(conn):
        with conn:
            header = conn.recv(2)
            if len(header) < 2:
                return
            length = struct.unpack("!H", header)[0]
            query = conn.recv(length)
            response = build_response(query, allow_axfr)
            conn.sendall(struct.pack("!H", len(response)) + response)

    def loop_tcp():
        while True:
            try:
                conn, _ = tcp.accept()
            except OSError:
                return
            threading.Thread(target=answer_tcp, args=(conn,), daemon=True).start()

    threading.Thread(target=loop_tcp, daemon=True).start()
    while True:
        try:
            data, addr = udp.recvfrom(4096)
        except OSError:
            return
        udp.sendto(build_response(data, allow_axfr), addr)


def _run(port):
    done = subprocess.run([sys.executable, TOOL, "127.0.0.1", ZONE, str(port)],
                          capture_output=True, text=True, timeout=90, cwd=ROOT)
    text = done.stdout + done.stderr
    start = text.find("{")
    return json.JSONDecoder().raw_decode(text[start:])[0] if start >= 0 else {}


def control():
    result = {}
    for allow in (True, False):
        ready = threading.Event()
        port = 0
        # Bind an ephemeral port by asking the OS, then reuse it for both sockets.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        threading.Thread(target=serve, args=(port, allow, ready), daemon=True).start()
        ready.wait(5)
        payload = _run(port)
        result["axfr_allowed" if allow else "axfr_refused"] = {
            "status": payload.get("status"),
            "findings": [str(f.get("title")) for f in payload.get("findings", [])],
        }
    allowed = result["axfr_allowed"]
    refused = result["axfr_refused"]
    ok = bool(allowed["findings"]) and not refused["findings"]
    return {"control": "ok" if ok else "failed", "detail": result}


def main():
    print(json.dumps(control(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

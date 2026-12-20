#!/usr/bin/env python3
"""A minimal SNMP agent: one community answers, the rest are silent.

    python3 scripts/snmp_control.py

Binding UDP/161 needs root, so `snmp_community_tester` takes its port from
`ARSENAL_SNMP_PORT` and this agent runs unprivileged. It answers a v2c GET for
the community `public` with a sysDescr value and stays silent for anything else,
which is the pair the tool has to tell apart: an agent that answers the wrong
community must not be reported as accepting it, and silence must not be reported
as a clean negative.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts", "snmp_community_tester.py")
GOOD = "public"
BAD = "arsenal-wrong-community"


def _length(value):
    if value < 0x80:
        return bytes([value])
    out = b""
    while value:
        out = bytes([value & 0xFF]) + out
        value >>= 8
    return bytes([0x80 | len(out)]) + out


def _tlv(tag, payload):
    return bytes([tag]) + _length(len(payload)) + payload


def _read_tlv(data, index):
    tag = data[index]
    length = data[index + 1]
    index += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[index:index + count], "big")
        index += count
    return tag, data[index:index + length], index + length


def respond(query, community):
    """A GetResponse echoing the request id and OID, with a sysDescr string."""

    _, message, _ = _read_tlv(query, 0)
    _, _, after_version = _read_tlv(message, 0)
    tag, community_value, after_community = _read_tlv(message, after_version)
    if community_value != community.encode():
        return None
    _, pdu, _ = _read_tlv(message, after_community)
    _, request_id, after_id = _read_tlv(pdu, 0)
    _, _, after_error = _read_tlv(pdu, after_id)          # error-status
    _, _, after_index = _read_tlv(pdu, after_error)       # error-index
    _, varbind_list, _ = _read_tlv(pdu, after_index)
    _, varbind, _ = _read_tlv(varbind_list, 0)
    _, oid, _ = _read_tlv(varbind, 0)
    value = _tlv(0x04, b"arsenal snmp control")
    binding = _tlv(0x30, _tlv(0x06, oid) + value)
    body = (request_id + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00")
            + _tlv(0x30, binding))
    pdu_out = _tlv(0xA2, body)
    message_out = _tlv(0x02, b"\x01") + _tlv(0x04, community.encode()) + pdu_out
    return _tlv(0x30, message_out)


def serve(port, ready):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    ready.set()
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            return
        answer = respond(data, GOOD)
        if answer:
            sock.sendto(answer, addr)


def control():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    ready = threading.Event()
    threading.Thread(target=serve, args=(port, ready), daemon=True).start()
    ready.wait(5)
    env = dict(os.environ, ARSENAL_SNMP_PORT=str(port))
    result = {}
    for community, label in ((GOOD, "good"), (BAD, "wrong")):
        done = subprocess.run([sys.executable, TOOL, "127.0.0.1", community],
                              capture_output=True, text=True, timeout=90, cwd=ROOT, env=env)
        text = done.stdout + done.stderr
        start = text.find("{")
        payload = json.JSONDecoder().raw_decode(text[start:])[0] if start >= 0 else {}
        result[label] = {
            "status": payload.get("status"),
            "findings": [str(item.get("title")) for item in payload.get("findings", [])],
        }
    ok = bool(result["good"]["findings"]) and not result["wrong"]["findings"]
    return {"control": "ok" if ok else "failed", "detail": result}


def main():
    print(json.dumps(control(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

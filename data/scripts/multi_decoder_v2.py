# -*- coding: utf-8 -*-
"""PCT Multi-Decoder v3.0 - 3 fixes over v2"""
import sys
import base64
import binascii
import urllib.parse
import json
import codecs
import re

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()


def identify_hash(s):
    """كشف نوع الـ Hash من طوله وصيغته"""
    s = s.strip()
    if s.startswith(("$2a$", "$2b$", "$2y$")): return "Bcrypt"
    if s.startswith("$argon2"): return "Argon2"
    if s.startswith("$6$"): return "SHA-512 crypt"
    if s.startswith("$5$"): return "SHA-256 crypt"
    if not re.fullmatch(r"[a-fA-F0-9]+", s): return None
    length_map = {32: "MD5", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256",
                  96: "SHA-384", 128: "SHA-512"}
    return length_map.get(len(s))


def is_valid_base64(s):
    """التحقق من Base64 مع دعم padding-less (FIX #2)"""
    s = re.sub(r"\s+", "", s)
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", s): return False, None
    # كان: len(s) % 4 != 0 -> return False  (صارم زيادة)
    # الآن: يقبل 0, 2, 3 (padding-less) - مش 1
    if len(s) % 4 not in (0, 2, 3): return False, None
    if len(s) < 4: return False, None
    try:
        padded = s + "=" * (-len(s) % 4)
        decoded = base64.b64decode(padded, validate=True).decode('utf-8')
        if all(32 <= ord(c) <= 126 or c in '\r\n\t' for c in decoded):
            return True, decoded
    except (binascii.Error, UnicodeDecodeError, ValueError):
        pass
    return False, None


def dec_hex_safe(s):
    """Hex decoder مع validation قوي (FIX #1)"""
    try:
        s_clean = re.sub(r"[\s:\-]", "", s)
        if len(s_clean) % 2 != 0: return None
        if not re.fullmatch(r"[0-9a-fA-F]+", s_clean): return None
        if len(s_clean) < 4: return None
        result = binascii.unhexlify(s_clean).decode('utf-8', 'strict')
        printable = sum(1 for c in result if c.isprintable() or c in '\n\r\t')
        if printable / max(len(result), 1) < 0.9: return None
        return result
    except Exception:
        return None


def try_decode(s):
    out = {
        "input": s,
        "input_length": len(s),
        "detected": [],
        "decoded": {},
        "hash_identified": None,
        "note": ""
    }

    # 1. JSON detection
    try:
        json.loads(s)
        out["note"] = "Input is already valid JSON (plaintext). No decoding needed."
        out["decoded"]["info"] = "Valid JSON detected"
        return out
    except (ValueError, TypeError):
        pass

    # 2. Hash identifier (FIX #3)
    hash_type = identify_hash(s)
    if hash_type:
        out["detected"].append({"name": f"Hash: {hash_type}", "confidence": 95})
        out["hash_identified"] = hash_type
        out["note"] = f"This looks like a {hash_type} hash (cannot be decoded, only cracked)."
        return out

    # 3. Base64 (padding-less support)
    is_b64, b64_result = is_valid_base64(s)
    if is_b64:
        out["detected"].append({"name": "Base64", "confidence": 90})
        out["decoded"]["base64"] = b64_result
        if b64_result.startswith("http"):
            out["decoded"]["url_detected"] = True

    # 4. Hex (with strict validation)
    hex_result = dec_hex_safe(s)
    if hex_result:
        out["detected"].append({"name": "Hex", "confidence": 85})
        out["decoded"]["hex"] = hex_result

    # 5. URL
    url_result = urllib.parse.unquote(s)
    if url_result != s:
        out["detected"].append({"name": "URL Encoding", "confidence": 80})
        out["decoded"]["url"] = url_result

    # 6. ROT13 (only if nothing detected)
    if not out["decoded"]:
        rot13_result = codecs.decode(s, 'rot_13')
        if rot13_result != s and " " in rot13_result:
            out["detected"].append({"name": "ROT13", "confidence": 70})
            out["decoded"]["rot13"] = rot13_result

    if not out["detected"]:
        out["note"] = "No encoding detected. May be plaintext or unsupported format."

    # The decoded values are the whole point and they had no cap: a base64 blob
    # decoded to megabytes of text and went into the report as one string.
    findings = []
    for name, value in out["decoded"].items():
        if name in ("info", "url_detected"):
            continue
        shown, note = _contract.cap_text(value, 500)
        findings.append(_contract.finding(
            title="Input decodes as %s" % name,
            severity="info",
            kind="decoded_%s" % name.replace(" ", "_").lower(),
            detail=shown,
            checked="ran the %s decoder over the %d-character input" % (name, len(s)),
            evidence_items=[_contract.evidence(
                "decode", name, shown + ((" " + note) if note else ""))],
            why_it_matters="The decoded form is what the next step reads, and it was only "
                           "in results before.",
            remediation="",
        ))
    out["status"] = "completed"
    out["summary"] = ("%d encoding(s) recognised: %s." % (
        len(findings), ", ".join(f["kind"].replace("decoded_", "") for f in findings))
        if findings else out.get("note") or "No encoding recognised.")
    out["findings"] = findings
    out["diagnostics"] = []
    return out


if __name__ == "__main__":
    # input() printed a "Text: " prompt to stdout ahead of the JSON, and blocked
    # with no stdin. Read stdin silently instead.
    s = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read().strip()
    print(json.dumps(_contract.add_requests_sent(try_decode(s)), indent=2, ensure_ascii=False))

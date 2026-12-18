#!/usr/bin/env python3
"""
أداة للتحقق من صحة عنوان إيثيريوم وفق معيار EIP‑55.
تستقبل العنوان من سطر الأوامر أو stdin وتطبع نتيجة JSON.
"""

import sys
import json
import re
import hashlib

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

try:  # keccak256 is what EIP-55 specifies; sha3_256 is a different hash
    from eth_utils import keccak as _keccak
except ImportError:  # depends on the install
    _keccak = None

def is_valid_hex_address(addr: str) -> bool:
    """يتأكد أن العنوان يتبع صيغة 0x متبوعة بـ40 حرفًا سداسي عشري."""
    return bool(re.fullmatch(r'0x[0-9a-fA-F]{40}', addr))

def _keccak_hex(data):
    """keccak256 hex digest, or None when no keccak backend is installed."""
    if _keccak is None:
        return None
    try:
        return _keccak(data).hex()
    except ImportError:
        # eth-utils is present but its backend (pycryptodome) is not.
        return None


def checksum_address(addr: str) -> str:
    """يرجع النسخة ذات التحقق من المجموع (EIP‑55)."""
    addr_clean = addr.lower().replace('0x', '')
    hash_hex = _keccak_hex(addr_clean.encode('utf-8'))
    if hash_hex is None:
        # Without keccak we cannot compute EIP-55; return the input rather
        # than a wrong checksum.
        return '0x' + addr_clean
    checksummed = '0x'
    for i, c in enumerate(addr_clean):
        if int(hash_hex[i], 16) >= 8:
            checksummed += c.upper()
        else:
            checksummed += c.lower()
    return checksummed

def main():
    if len(sys.argv) > 1:
        input_addr = sys.argv[1].strip()
    else:
        input_addr = sys.stdin.read().strip()
    result = {
        "address": input_addr,
        "valid": False,
        "checksum_correct": False,
        "checksummed": None,
        "checksum_verified": _keccak_hex(b"") is not None
    }
    if is_valid_hex_address(input_addr):
        result["valid"] = True
        checksummed = checksum_address(input_addr)
        result["checksummed"] = checksummed
        result["checksum_correct"] = (input_addr == checksummed)
    # A bare {address, valid, ...} object says nothing the engine can read, and
    # "valid" here means only that it is 40 hex characters: a wrong checksum is
    # how a typo turns into someone else's address.
    findings = []
    if result["valid"] and result["checksum_verified"] and not result["checksum_correct"]:
        findings.append(_contract.finding(
            title="Address fails its EIP-55 checksum",
            severity="medium",
            kind="address_checksum_mismatch",
            detail="the mixed-case form does not match the checksum for these bytes",
            checked="computed keccak256 over the lowercase address and compared the case",
            evidence_items=[_contract.evidence("input", "address", input_addr),
                            _contract.evidence("computed", "checksummed",
                                               result["checksummed"] or "")],
            why_it_matters="A checksum exists to catch one wrong character, and a wrong "
                           "character sends funds somewhere nobody controls.",
            remediation="Re-copy the address from the source, do not retype it.",
        ))
    if not result["valid"]:
        _contract.emit(_contract.not_checked(
            tool="wallet_address_validator", target=input_addr or None,
            reason="not an Ethereum address (expected 0x and 40 hex characters)",
            check="input", results=result))
    _contract.emit(_contract.report(
        tool="wallet_address_validator",
        target=input_addr,
        status="completed",
        summary="%s: %s." % (input_addr,
                             "checksum matches" if result["checksum_correct"]
                             else "checksum does not match"),
        findings=findings,
        results=result,
        diagnostics=[] if result["checksum_verified"] else
                    [{"check": "checksum",
                      "message": "no keccak backend, so the EIP-55 checksum was not verified"}],
        extra={"version": "1.0.0"},
    ))

if __name__ == "__main__":
    main()

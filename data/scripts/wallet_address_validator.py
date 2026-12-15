#!/usr/bin/env python3
"""
أداة للتحقق من صحة عنوان إيثيريوم وفق معيار EIP‑55.
تستقبل العنوان من سطر الأوامر أو stdin وتطبع نتيجة JSON.
"""

import sys
import json
import re
import hashlib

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
    print(json.dumps(result, ensure_ascii=False))

if __name__ == "__main__":
    main()

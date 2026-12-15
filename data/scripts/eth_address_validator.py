#!/usr/bin/env python3
"""Validator for Ethereum‑like addresses (EIP‑55 checksum). Accepts chain and address via CLI or stdin. Outputs JSON result."""
import sys, json, re, hashlib

def is_valid_eth_address(addr):
    if not isinstance(addr, str):
        return False
    if not re.fullmatch(r'0x[0-9a-fA-F]{40}', addr):
        return False
    # checksum verification (EIP‑55)
    addr_body = addr[2:]
    addr_lower = addr_body.lower()
    keccak = hashlib.sha3_256()
    keccak.update(addr_lower.encode())
    hash_hex = keccak.hexdigest()
    for i, c in enumerate(addr_body):
        if c.isalpha():
            if int(hash_hex[i], 16) >= 8:
                if c != c.upper():
                    return False
            else:
                if c != c.lower():
                    return False
    return True

def main():
    if len(sys.argv) >= 3:
        chain = sys.argv[1].lower()
        address = sys.argv[2]
    else:
        data = sys.stdin.read().strip().split()
        if len(data) >= 2:
            chain, address = data[0].lower(), data[1]
        else:
            print(json.dumps({"error": "Missing arguments"}))
            sys.exit(1)
    result = {
        "chain": chain,
        "address": address,
        "valid": is_valid_eth_address(address)
    }
    print(json.dumps(result))

if __name__ == "__main__":
    main()

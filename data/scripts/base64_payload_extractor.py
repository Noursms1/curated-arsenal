#!/usr/bin/env python3
"""Base64 payload extractor.

Reads binary data from a file passed as argument or from stdin,
searches for Base64-encoded strings, decodes them, and prints a JSON
with the list of decoded payloads (hex representation)."""
import sys, re, base64, json

def read_input():
    if len(sys.argv) > 1:
        with open(sys.argv[1], 'rb') as f:
            return f.read()
    else:
        return sys.stdin.buffer.read()

def find_base64(data):
    pattern = re.compile(rb'(?:[A-Za-z0-9+/]{4}){2,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?')
    return pattern.findall(data)

def decode_payloads(matches):
    decoded = []
    for m in matches:
        try:
            raw = base64.b64decode(m, validate=True)
            decoded.append(raw.hex())
        except Exception:
            continue
    return decoded

def main():
    data = read_input()
    matches = find_base64(data)
    payloads = decode_payloads(matches)
    result = {"base64_payloads": payloads}
    print(json.dumps(result, ensure_ascii=False))

if __name__ == "__main__":
    main()

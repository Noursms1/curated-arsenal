#!/usr/bin/env python3
"""Hash identifier tool.
Detect possible hash algorithms (MD5, SHA1, SHA224, SHA256, SHA384, SHA512)
based on length and character set of a given hex string.
Accepts input via command line argument or stdin.
Outputs JSON to stdout.
"""
import sys, argparse, json, re

def identify_hash(s):
    s = s.strip().lower()
    if not re.fullmatch(r'[0-9a-f]+', s):
        return []
    length = len(s)
    mapping = {
        32: ['MD5'],
        40: ['SHA1'],
        56: ['SHA224'],
        64: ['SHA256'],
        96: ['SHA384'],
        128: ['SHA512'],
    }
    return mapping.get(length, [])

def main():
    parser = argparse.ArgumentParser(description='Identify possible hash algorithms.')
    parser.add_argument('hash', nargs='?', help='Hexadecimal hash string')
    args = parser.parse_args()
    input_hash = args.hash
    if input_hash is None:
        input_hash = sys.stdin.read().strip()
    possible = identify_hash(input_hash)
    result = {
        'input': input_hash,
        'possible_algorithms': possible
    }
    json.dump(result, sys.stdout, ensure_ascii=False)
    sys.stdout.write('\
')

if __name__ == '__main__':
    main()

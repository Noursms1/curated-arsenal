#!/usr/bin/env python3
"""
Password strength analyzer.
Accepts a password via command line argument or stdin and prints JSON with analysis.
"""

import sys
import json
import argparse
import math
import string

def estimate_entropy(pwd):
    pool = 0
    if any(c.islower() for c in pwd):
        pool += 26
    if any(c.isupper() for c in pwd):
        pool += 26
    if any(c.isdigit() for c in pwd):
        pool += 10
    if any(c in string.punctuation for c in pwd):
        pool += len(string.punctuation)
    if any(c not in string.printable for c in pwd):
        pool += 32
    if pool == 0:
        return 0
    return len(pwd) * math.log2(pool)

def analyze(pwd):
    length = len(pwd)
    entropy = estimate_entropy(pwd)
    score = min(100, int(entropy * 2))
    suggestions = []
    if length < 8:
        suggestions.append("اجعل كلمة السر أطول من 8 أحرف")
    if not any(c.islower() for c in pwd):
        suggestions.append("استخدم أحرف صغيرة")
    if not any(c.isupper() for c in pwd):
        suggestions.append("استخدم أحرف كبيرة")
    if not any(c.isdigit() for c in pwd):
        suggestions.append("استخدم أرقام")
    if not any(c in string.punctuation for c in pwd):
        suggestions.append("استخدم رموز خاصة")
    return {
        "length": length,
        "entropy_bits": round(entropy, 2),
        "score": score,
        "suggestions": suggestions
    }

def main():
    parser = argparse.ArgumentParser(description="Password strength analyzer")
    parser.add_argument("password", nargs="?", help="Password to analyze")
    args = parser.parse_args()
    pwd = args.password
    if pwd is None:
        pwd = sys.stdin.read().strip()
    result = analyze(pwd)
    json.dump(result, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\
")

if __name__ == "__main__":
    main()

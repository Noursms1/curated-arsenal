#!/usr/bin/env python3
"""
فحص رؤوس الأمان في استجابة HTTP.
"""

import sys
import json
import argparse
import requests
import os


def _session_headers():
    """The test-account session this run was given, if any.

    A session arrives in the environment, never in the arguments: the runner
    passes it for a tool that declares it can use one. With none, this is empty
    and the tool makes the same anonymous request it always did.
    """
    out = {}
    cookie = os.environ.get("ARSENAL_SESSION_COOKIE", "").strip()
    if cookie:
        out["Cookie"] = cookie
    for line in os.environ.get("ARSENAL_SESSION_HEADERS", "").splitlines():
        name, _, value = line.partition(":")
        if name.strip() and value.strip():
            out[name.strip()] = value.strip()
    return out



def main():
    parser = argparse.ArgumentParser(description="فحص رؤوس الأمان في استجابة HTTP.")
    parser.add_argument("url", nargs="?", help="عنوان URL المستهدف")
    args = parser.parse_args()

    if not args.url:
        # قراءة العنوان من stdin إذا لم يُعطى في سطر الأوامر
        url = sys.stdin.read().strip()
    else:
        url = args.url

    try:
        resp = requests.get(url, timeout=10, verify=False, headers=_session_headers())
    except Exception as e:
        result = {"error": str(e)}
        print(json.dumps(result, ensure_ascii=False))
        return

    security_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Referrer-Policy",
        "Permissions-Policy",
    ]

    present = {h: resp.headers.get(h) for h in security_headers if h in resp.headers}
    missing = [h for h in security_headers if h not in resp.headers]

    output = {
        "url": url,
        "present_headers": present,
        "missing_headers": missing,
        "status_code": resp.status_code,
    }
    print(json.dumps(output, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()

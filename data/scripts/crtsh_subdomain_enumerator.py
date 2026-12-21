#!/usr/bin/env python3
"""
أداة لاسترجاع جميع النطاقات الفرعية (subdomains) لاسم نطاق معين
باستخدام قاعدة بيانات شهادات crt.sh.
"""

import sys
import json
import requests
import _tls

def fetch_subdomains(domain):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=10, verify=_tls.verify())
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return []
    subs = set()
    for entry in data:
        name = entry.get("name_value")
        if name:
            for sub in name.splitlines():
                subs.add(sub.strip())
    return sorted(subs)

def main():
    _tls.consume()
    if len(sys.argv) > 1:
        domain = sys.argv[1]
    else:
        domain = sys.stdin.read().strip()
    if not domain:
        print(json.dumps({"error": "No domain provided"}))
        return
    subdomains = fetch_subdomains(domain)
    print(json.dumps({"domain": domain, "subdomains": subdomains}, ensure_ascii=False))

if __name__ == "__main__":
    main()

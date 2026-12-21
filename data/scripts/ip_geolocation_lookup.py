#!/usr/bin/env python3

"""
IP Geolocation Lookup

هذه الأداة تستقبل عنوان IP من سطر الأوامر أو من stdin وتستعلم عن موقعه الجغرافي عبر خدمة ip-api.com.
تُعيد النتيجة كـ JSON على stdout.
"""
import sys, json, requests

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402
import _tls

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()


def main():
    # قراءة عنوان IP من argv أو stdin
    _tls.consume()
    if len(sys.argv) > 1:
        ip = sys.argv[1].strip()
    else:
        ip = sys.stdin.read().strip()

    if not ip:
        # A bare {"error": ...} with exit 0 read as a result.
        print(json.dumps(_contract.not_checked(
            tool="ip_geolocation_lookup", target=None,
            reason="no IP address was given", check="input"), ensure_ascii=False))
        return 1

    try:
        resp = requests.get("http://ip-api.com/json/%s" % ip, timeout=10, verify=_tls.verify())
        data = resp.json()
    except Exception as e:
        print(json.dumps(_contract.not_checked(
            tool="ip_geolocation_lookup", target=ip,
            reason="the lookup service did not answer: %s" % e, check="lookup"),
            ensure_ascii=False))
        return 1

    # The service answers with its own object. It is a fact lookup, not a
    # vulnerability: what it found goes in results, with the service's own
    # failure status kept visible instead of being printed as if it were data.
    if str(data.get("status") or "").lower() == "fail":
        print(json.dumps(_contract.not_checked(
            tool="ip_geolocation_lookup", target=ip,
            reason="the service refused the lookup: %s" % (data.get("message") or "no reason"),
            check="lookup"), ensure_ascii=False))
        return 1

    print(json.dumps(_contract.report(
        tool="ip_geolocation_lookup",
        target=ip,
        status="completed",
        summary="%s: %s, %s, %s." % (ip, data.get("country") or "unknown country",
                                     data.get("city") or "unknown city",
                                     data.get("isp") or "unknown network"),
        findings=[],
        results=data,
        diagnostics=[],
        extra={"version": "1.0.0"},
    ), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    main()

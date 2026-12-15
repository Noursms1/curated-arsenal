#!/usr/bin/env python3

"""
IP Geolocation Lookup

هذه الأداة تستقبل عنوان IP من سطر الأوامر أو من stdin وتستعلم عن موقعه الجغرافي عبر خدمة ip-api.com.
تُعيد النتيجة كـ JSON على stdout.
"""
import sys, json, requests


def main():
    # قراءة عنوان IP من argv أو stdin
    if len(sys.argv) > 1:
        ip = sys.argv[1].strip()
    else:
        ip = sys.stdin.read().strip()

    if not ip:
        print(json.dumps({"error": "No IP provided"}, ensure_ascii=False))
        return

    try:
        # طلب إلى ip-api.com (بدون تحقق SSL لتقليل المتطلبات)
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=10, verify=False)
        data = resp.json()
    except Exception as e:
        print(json.dumps({"error": str(e)}, ensure_ascii=False))
        return

    # طباعة النتيجة بصيغة JSON
    print(json.dumps(data, ensure_ascii=False))


if __name__ == "__main__":
    main()

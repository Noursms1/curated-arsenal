import sys
import json
import requests
from urllib.parse import urlparse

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

# A cap on what one run prints, so a domain with a long archive history cannot
# produce a dump that drowns the report it feeds. The count of what was found is
# kept beside the count of what is listed.
DEFAULT_LIMIT = 2000

SOURCE = "wayback-cdx"


def fetch_subdomains(domain, limit=DEFAULT_LIMIT, timeout=15):
    """تسترجع النطاقات الفرعية من أرشيف Wayback باستخدام API CDX.

    تُعيد dict يحمل الحالة والعدد والمضيفين. الخطأ لا يأخذ مكان القائمة: كان
    يعود {"error": ...} حيث يتوقع القارئ قائمة، فيقرأ الفشل كأنه لا مضيفين.
    """
    api_url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
    )
    result = {
        "domain": domain,
        "source": SOURCE,
        "status": "ok",
        "count": 0,
        "returned": 0,
        "limit": limit,
        "truncated": False,
        "summary": "",
        "subdomains": [],
    }
    try:
        resp = requests.get(api_url, timeout=timeout, verify=_tls.verify())
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        # The check did not run. Say so, and leave the list empty and named.
        result["status"] = "not_checked"
        result["error"] = "%s: %s" % (type(e).__name__, e)
        result["summary"] = (
            "Not checked: %s could not read the archive for %s (%s). No host was read."
            % (SOURCE, domain, type(e).__name__)
        )
        return result

    subdomains = set()
    for entry in data:
        # كل entry هو قائمة ذات عنصر واحد يحتوي على URL كامل
        if not entry:
            continue
        url = entry[0]
        parsed = urlparse(url)
        host = parsed.hostname
        if host and host.endswith('.' + domain):
            subdomains.add(host)

    ordered = sorted(subdomains)
    kept = ordered[:limit] if limit and limit > 0 else ordered
    result["count"] = len(ordered)
    result["returned"] = len(kept)
    result["truncated"] = len(kept) < len(ordered)
    result["subdomains"] = kept
    result["summary"] = _summary(domain, len(ordered), len(kept), limit)
    return result


def _summary(domain, found, kept, limit):
    """One line above the result: how many there were, and how many are here."""
    if found == 0:
        return "The archive answered for %s with no host under it." % domain
    if kept < found:
        return ("%d archived host(s) under %s; the first %d are listed, capped by "
                "--limit %d." % (found, domain, kept, limit))
    return "%d archived host(s) under %s; all of them are listed." % (found, domain)


def main(argv=None):
    _tls.consume()
    argv = list(sys.argv[1:] if argv is None else argv)
    domain = argv[0].strip() if argv else sys.stdin.read().strip()
    limit = DEFAULT_LIMIT
    for token in argv[1:]:
        if token.startswith("--limit="):
            limit = int(token.split("=", 1)[1])
    if not domain:
        print(json.dumps({"status": "not_checked",
                          "error": "no domain provided",
                          "summary": "Not checked: no domain was given.",
                          "subdomains": []}, ensure_ascii=False))
        return 2
    result = fetch_subdomains(domain, limit=limit)
    _contract.add_requests_sent(result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())

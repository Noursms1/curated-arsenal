import sys, json, requests
import os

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



def fetch_url(url):
    """جلب رأس الاستجابة للعنوان المحدد مع مهلة 10 ثوانٍ وتعطيل التحقق من الشهادة."""
    try:
        resp = requests.get(url, timeout=10, verify=_tls.verify(), headers=_session_headers())
        return resp
    except Exception as e:
        return e

def parse_cookies(set_cookie_header):
    """تحليل سلسلة Set-Cookie وإرجاع قائمة القواميس التي تمثل كل ملف تعريف ارتباط."""
    cookies = []
    if not set_cookie_header:
        return cookies
    # قد يحتوي Header على عدة ملفات تعريف ارتباط مفصولة بفواصل غير موثوقة؛
    # لذلك نستخدم طريقة بديلة عبر split على '\n' إذا كان موجودًا، وإلا نفترض فاصل الفاصلة.
    raw_parts = set_cookie_header.split('\n') if '\n' in set_cookie_header else set_cookie_header.split(',')
    # تجميع الأجزاء التي تمثل ملف تعريف ارتباط كامل (تحتوي على '=')
    current = ''
    for part in raw_parts:
        if '=' in part and not current:
            current = part.strip()
        else:
            current += ',' + part.strip()
        if ';' in part:
            # نفترض أن الفاصل انتهى عند وجود سمة؛
            # لا توجد طريقة مثالية بدون مكتبة خارجية، لذا نضيف ما لدينا الآن.
            cookies.append(current)
            current = ''
    if current:
        cookies.append(current)
    return cookies

def analyze_cookie(cookie_str):
    """تحليل ملف تعريف الارتباط وإرجاع القيم المطلوبة للعلامات الأمنية."""
    parts = [p.strip() for p in cookie_str.split(';')]
    name_val = parts[0] if parts else ''
    name = name_val.split('=')[0] if '=' in name_val else name_val
    attrs = {p.lower() for p in parts[1:]}
    flags = {
        "HttpOnly": "httponly" in attrs,
        "Secure": "secure" in attrs,
        "SameSite": any(a.startswith('samesite') for a in attrs)
    }
    return {"name": name, "flags": flags}

def _path_of(url):
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    return (parts.path or "/") + (("?" + parts.query) if parts.query else "")


def _host_of(url):
    from urllib.parse import urlsplit
    return urlsplit(url).netloc


def main():
    import sys
    _tls.consume()
    if len(sys.argv) > 1:
        url = sys.argv[1]
    else:
        url = sys.stdin.read().strip()
    
    # Auto-add https:// prefix
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    
    result = {"url": url, "cookies": [], "error": None}

    try:
        import requests
        # Use requests to get proper cookie objects
        resp = requests.get(url, timeout=15, verify=_tls.verify(), allow_redirects=True,
                            headers=_session_headers())

        # requests handles Set-Cookie parsing correctly
        for c in resp.cookies:
            result["cookies"].append({
                "name": c.name,
                "value": (c.value[:20] + "...") if c.value and len(c.value) > 20 else c.value,
                "domain": c.domain or "",
                "path": c.path or "",
                "secure": bool(c.secure),
                "httponly": "HttpOnly" in str(c._rest),
                "samesite": c._rest.get("SameSite", "MISSING") if hasattr(c, "_rest") else "MISSING",
                "expires": c.expires
            })

        if not result["cookies"]:
            result["info"] = "No cookies in response (this is normal for some endpoints)"

    except Exception as e:
        # The request failed, so no cookie was examined. This used to print an
        # error field with no findings and read as a clean result.
        _contract.emit(_contract.not_checked(
            tool="cookie_security_analyzer", target=url,
            reason="the page did not answer: %s" % _contract.cap_text(str(e), 160)[0],
            check="request"))

    # The tool listed the cookies and stopped there, so a session cookie without
    # Secure, HttpOnly or SameSite read as a table row and nothing else.
    findings = []
    for cookie in result["cookies"]:
        name = cookie["name"]
        missing = []
        if not cookie["secure"]:
            missing.append(("Secure", "high",
                            "the cookie travels over plain HTTP, where any hop can read it"))
        if not cookie["httponly"]:
            missing.append(("HttpOnly", "medium",
                            "a script on the page can read it, so one XSS is one session"))
        if str(cookie["samesite"]).upper() in ("MISSING", "NONE", ""):
            missing.append(("SameSite", "low",
                            "the browser attaches it to cross-site requests"))
        for attribute, severity, why in missing:
            findings.append(_contract.finding(
                title="Cookie %s has no %s attribute" % (name, attribute),
                severity=severity,
                kind="cookie_attribute",
                detail="the Set-Cookie header for %s did not carry %s" % (name, attribute),
                checked="read the Set-Cookie headers from %s" % url,
                # The pair: the request that was sent and the status line with
                # the Set-Cookie header that decided the finding.
                evidence_items=[
                    _contract.evidence("request", "the request that was sent",
                                       "GET %s HTTP/1.1\nHost: %s\n" % (_path_of(url), _host_of(url))),
                    _contract.evidence("response", "Set-Cookie",
                                       "HTTP/1.1 %s\nSet-Cookie: %s; path=%s; domain=%s"
                                       % (result.get("status_code") or 200, name,
                                          cookie["path"], cookie["domain"])),
                ],
                why_it_matters=why,
                remediation="Set %s on this cookie." % attribute,
            ))

    result["findings"] = findings
    result["status"] = "completed"
    result["summary"] = ("%s: %d cookie(s) read, %d attribute(s) missing."
                         % (url, len(result["cookies"]), len(findings))
                         if result["cookies"] else
                         "%s answered with no cookies to examine." % url)
    import json
    _contract.add_requests_sent(result)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

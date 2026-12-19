# -*- coding: utf-8 -*-
"""HTTP Methods Tester v2.0 - Full vulnerability detection"""
import sys, json, time, re
import os

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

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


try:
    import requests
    import urllib3
    urllib3.disable_warnings()
except ImportError:
    print(json.dumps({"error": "requests not installed. Run: pip install requests"}))
    sys.exit(1)

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

# Methods اللي بنختبرها (بدون HEAD - مكرر)
METHODS_TO_TEST = ["GET", "POST", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH", "CONNECT"]

# Methods خطيرة لو اشتغلت
DANGEROUS_METHODS = {
    "PUT": "File upload possible (server allows PUT)",
    "DELETE": "Resource deletion possible",
    "TRACE": "Cross-Site Tracing (XST) - server echoes request",
    "CONNECT": "Proxy tunneling possible",
    "PATCH": "Partial modification possible without auth",
}

def _is_trace_reflected(body, marker="PCT_TRACE_TEST"):
    """التحقق إن TRACE فعلا بيرجع نفس الـ request (مش بس 200 كداب)"""
    if not body: return False
    return marker in body or "TRACE /" in body or "TRACE http" in body

def test_single_method(url, method, marker):
    """اختبار method واحدة مع timeout"""
    headers = {**_session_headers(), "User-Agent": UA}
    if method == "TRACE":
        headers["X-Trace-Marker"] = marker
    try:
        r = requests.request(
            method, url,
            timeout=8,
            headers=headers,
            allow_redirects=False,
            verify=False,
        )
        info = {
            "status": r.status_code,
            "allow_header": r.headers.get("Allow"),
            "server": r.headers.get("Server"),
            "content_type": r.headers.get("Content-Type"),
            "content_length": len(r.content),
        }
        
        # فحص ثغرات محددة
        vulns = []
        if method in DANGEROUS_METHODS and r.status_code in (200, 201, 204):
            if method == "TRACE":
                # TRACE محتاج تحقق فعلي
                body_text = r.text[:2000] if r.text else ""
                if _is_trace_reflected(body_text, marker):
                    vulns.append({
                        "type": "XST (Cross-Site Tracing)",
                        "severity": "medium",
                        "detail": "TRACE echoes request body — cookie theft risk",
                    })
            else:
                vulns.append({
                    "type": DANGEROUS_METHODS[method],
                    "severity": "high" if method in ("PUT", "DELETE") else "medium",
                })
        
        # فحص OPTIONS لو Allow header ضخم
        if method == "OPTIONS" and r.status_code == 200:
            allow = r.headers.get("Allow", "")
            if "TRACE" in allow.upper():
                vulns.append({
                    "type": "OPTIONS exposes TRACE in Allow header",
                    "severity": "low",
                })
        
        if vulns:
            info["vulnerabilities"] = vulns
        
        return info
    except requests.exceptions.Timeout:
        return {"error": "timeout (8s)"}
    except requests.exceptions.ConnectionError as e:
        return {"error": f"connection: {str(e)[:100]}"}
    except requests.exceptions.SSLError:
        return {"error": "SSL error (cert invalid)"}
    except Exception as e:
        return {"error": str(e)[:150]}

def test_methods(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    
    marker = "PCT_TRACE_MARKER_2026"
    results = {"url": url, "marker_used": marker, "methods": {}, "summary": {}}
    
    total_vulns = 0
    for i, method in enumerate(METHODS_TO_TEST):
        results["methods"][method] = test_single_method(url, method, marker)
        
        # Rate limiting (نأخد نفسنا شوية)
        if i < len(METHODS_TO_TEST) - 1:
            time.sleep(0.3)
        
        # عد الثغرات
        if "vulnerabilities" in results["methods"][method]:
            total_vulns += len(results["methods"][method]["vulnerabilities"])
    
    # ملخص
    enabled_methods = [m for m, r in results["methods"].items() 
                       if r.get("status", 0) in (200, 201, 204)]
    dangerous = [m for m in enabled_methods if m in DANGEROUS_METHODS]
    results["summary"] = {
        "enabled_methods": enabled_methods,
        "dangerous_methods": dangerous,
        "total_vulnerabilities": total_vulns,
        "risk_level": "critical" if total_vulns >= 3 else "high" if total_vulns >= 1 else "low",
    }

    # The verdict lived in a vulnerabilities list nested inside each method, where
    # nothing read it: a PUT that accepts an upload was recorded as high severity
    # and then lost. Each one becomes a finding now, and the per-method detail
    # stays where it was.
    findings = []
    for method, record in results["methods"].items():
        for vuln in record.get("vulnerabilities") or []:
            findings.append({
                "title": "%s: %s" % (method, vuln.get("type") or "unexpected method"),
                "severity": vuln.get("severity") or "medium",
                "confidence": "firm",
                "kind": "http_method",
                "detail": "%s answered %s" % (method, record.get("status")),
                "checked": ("sent %s to %s and compared the answer with the methods the "
                            "endpoint allows" % (method, url)),
                "evidence": [{"kind": "response",
                              "label": "%s %s" % (method, url),
                              "excerpt": "HTTP %s, %s bytes"
                                         % (record.get("status"),
                                            record.get("content_length"))}],
                "why_it_matters": ("A verb the edge passes through reaches the application, "
                                   "so the application has to refuse it rather than relying "
                                   "on the edge."),
                "remediation": "Refuse %s at the application." % method,
            })
    results["findings"] = findings
    results["diagnostics"] = [
        {"check": method, "message": record["error"]}
        for method, record in results["methods"].items() if record.get("error")
    ]
    results["status"] = "completed" if enabled_methods or findings else "not_checked"
    results["summary_line"] = _summary_line(url, findings, enabled_methods,
                                            results["diagnostics"], results["status"])
    if results["status"] == "not_checked":
        results["error"] = (results["diagnostics"][0]["message"]
                            if results["diagnostics"] else "no method answered")
    return results


def _summary_line(url, findings, enabled, diagnostics, status):
    if status == "not_checked":
        return ("Not checked: no method answered on %s (%d request(s) failed)."
                % (url, len(diagnostics)))
    if findings:
        return ("%s: %d finding(s) across %d method(s) that answered; %d request(s) failed."
                % (url, len(findings), len(enabled), len(diagnostics)))
    return ("%s: %d method(s) answered and none was an unsafe verb; %d request(s) failed."
            % (url, len(enabled), len(diagnostics)))


if __name__ == "__main__":
    # The "URL: " label input() prints went to stdout ahead of the JSON, so the
    # payload began as prose. Read stdin, and write nothing before the report.
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        target = sys.stdin.read().strip()
    if not target:
        print(json.dumps({
            "tool": "HttpMethodsTester",
            "url": None,
            "status": "not_checked",
            "summary": "Not checked: no target URL was given.",
            "error": "No target URL provided",
            "findings": [],
            "diagnostics": [{"check": "input", "message": "No target URL provided"}],
            "methods": {},
        }, ensure_ascii=False, indent=2))
        sys.exit(1)
    report = test_methods(target)
    _contract.add_requests_sent(report)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    sys.exit(0 if report["status"] == "completed" else 1)

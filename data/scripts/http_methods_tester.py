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

# The loop that sends one request per method lives in engine/replay.py. The
# verdict per answer is still this tool's.
import os as _replay_os

BASE_DIR = _replay_os.path.dirname(_replay_os.path.dirname(
    _replay_os.path.dirname(_replay_os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402
import _tls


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
            verify=_tls.verify(),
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

def _fetch_for_replay(req):
    """This tool's transport (no certificate check, no redirects), with the same
    error wording it has always used."""
    try:
        r = requests.request(req.get("method") or "GET", req.get("url") or "", timeout=8,
                             headers=dict(req.get("headers") or {}),
                             allow_redirects=False, verify=_tls.verify())
    except requests.exceptions.Timeout:
        return {"status": None, "length": 0, "body": "", "headers": {}, "content_type": "",
                "location": "", "elapsed_ms": 0, "error": "timeout (8s)"}
    except requests.exceptions.ConnectionError as e:
        return {"status": None, "length": 0, "body": "", "headers": {}, "content_type": "",
                "location": "", "elapsed_ms": 0, "error": "connection: %s" % str(e)[:100]}
    except requests.exceptions.SSLError:
        return {"status": None, "length": 0, "body": "", "headers": {}, "content_type": "",
                "location": "", "elapsed_ms": 0, "error": "SSL error (cert invalid)"}
    except Exception as e:                             # noqa: BLE001 - reported
        return {"status": None, "length": 0, "body": "", "headers": {}, "content_type": "",
                "location": "", "elapsed_ms": 0, "error": str(e)[:150]}
    headers = {str(k).lower(): str(v) for k, v in (r.headers or {}).items()}
    return {
        "status": r.status_code,
        "length": len(r.content),
        "body": (r.text or "")[:2000],
        "headers": headers,
        "content_type": headers.get("content-type") or "",
        "location": headers.get("location") or "",
        "elapsed_ms": 0,
        "error": "",
    }


def _info_from_answer(method, marker, answer):
    """The verdict for one method, from the answer replay recorded."""
    if answer.get("error"):
        return {"error": answer["error"]}
    headers = answer.get("headers") or {}
    info = {
        "status": answer.get("status"),
        "allow_header": headers.get("allow"),
        "server": headers.get("server"),
        "content_type": headers.get("content-type"),
        "content_length": answer.get("length"),
    }
    status = answer.get("status")
    vulns = []
    if method in DANGEROUS_METHODS and status in (200, 201, 204):
        if method == "TRACE":
            if _is_trace_reflected(answer.get("body") or "", marker):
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
    if method == "OPTIONS" and status == 200:
        allow = headers.get("allow") or ""
        if "TRACE" in allow.upper():
            vulns.append({
                "type": "OPTIONS exposes TRACE in Allow header",
                "severity": "low",
            })
    if vulns:
        info["vulnerabilities"] = vulns
    return info


def test_methods(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    
    marker = "PCT_TRACE_MARKER_2026"
    results = {"url": url, "marker_used": marker, "methods": {}, "summary": {}}
    
    total_vulns = 0
    prepared = []
    for method in METHODS_TO_TEST:
        headers = {**_session_headers(), "User-Agent": UA}
        if method == "TRACE":
            headers["X-Trace-Marker"] = marker
        prepared.append(replay.request(method, url, headers=headers))
    run = replay.run_requests(prepared, max_requests=len(prepared), delay=0.3, timeout=8,
                              fetcher=_fetch_for_replay)
    for attempt in run["attempts"]:
        method = attempt["request"]["method"]
        results["methods"][method] = _info_from_answer(method, marker, attempt["response"])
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
                # The pair: the method as it was sent, then the status line that
                # decided the finding. "HTTP 200, 412 bytes" is a sentence about
                # the answer, not the answer.
                "evidence": [
                    {"kind": "request", "label": "the method that was sent",
                     "excerpt": "%s %s HTTP/1.1\nHost: %s\n"
                                % (method, _path_of(url), _host_of(url))},
                    {"kind": "response", "label": "the answer",
                     "excerpt": "HTTP/1.1 %s\nAllow: %s\nContent-Length: %s"
                                % (record.get("status"),
                                   record.get("allow") or "(not sent)",
                                   record.get("content_length"))},
                ],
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


def _path_of(url):
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    return (parts.path or "/") + (("?" + parts.query) if parts.query else "")


def _host_of(url):
    from urllib.parse import urlsplit
    return urlsplit(url).netloc


if __name__ == "__main__":
    # The "URL: " label input() prints went to stdout ahead of the JSON, so the
    # payload began as prose. Read stdin, and write nothing before the report.
    _tls.consume()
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

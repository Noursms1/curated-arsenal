# -*- coding: utf-8 -*-
"""
=============================================================================
 PCT Leak Monitor v2.0
-----------------------------------------------------------------------------
 بديل كامل لأداة فحص التسريبات القديمة.
 
 الميزات:
 - HIBP Pwned Passwords (مجاني، بدون مفتاح، k-anonymity)
 - HIBP Breaches (مفتاح اختياري)
 - LeakCheck.io (مفتاح اختياري)
 - البحث المحلي في ملفات تسريبات (CSV/TXT/JSON/SQL)
 - تحليل قوة كلمة المرور (zxcvbn إن وجد)
 
 الإخراج: JSON على stdout (متوافق مع PCT Tool Runner)
 التشخيص: stderr

 ⚠️ قانوني: للاستخدام على بياناتك أو البيانات المصرح لك بفحصها فقط.
=============================================================================
"""

import os
import sys
import json
import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()


# محاولة تحميل مكتبات اختيارية
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from zxcvbn import zxcvbn
    HAS_ZXCVBN = True
except ImportError:
    HAS_ZXCVBN = False

try:
    from dotenv import load_dotenv
    _root = Path(__file__).resolve().parent.parent.parent
    load_dotenv(dotenv_path=_root / ".env", override=False)
except (ImportError, OSError):
    pass


# ============================================================================
# Config
# ============================================================================
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "").strip()
LEAKCHECK_API_KEY = os.getenv("LEAKCHECK_API_KEY", "").strip()
HIBP_USER_AGENT = "PCT-LeakMonitor/2.0"
EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
MAX_LOCAL_FILE_SIZE = 500 * 1024 * 1024  # 500 MB


def _log(msg):
    """كل التشخيص يروح stderr"""
    print(f"[LEAK] {msg}", file=sys.stderr, flush=True)


# ============================================================================
# 1) Password Pwned Check (FREE - no key needed)
# ============================================================================
def check_password_pwned(password):
    """
    فحص كلمة المرور عبر HIBP Pwned Passwords (k-anonymity).
    مجاني تماماً، لا يحتاج مفتاح، ولا يرسل كلمة المرور كاملة.
    """
    if not HAS_REQUESTS:
        return {"error": "requests library not installed. Run: pip install requests"}
    if not password:
        return {"error": "password is required"}

    # SHA-1 hash → أول 5 حروف تتبعت، الباقي يتم مقارنته محلياً
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        _log(f"Checking password hash (prefix={prefix[:2]}...)")
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        r = requests.get(url, headers={"User-Agent": HIBP_USER_AGENT}, timeout=15)

        if r.status_code != 200:
            return {"error": f"HIBP API error: HTTP {r.status_code}"}

        for line in r.text.splitlines():
            parts = line.split(":")
            if len(parts) == 2 and parts[0] == suffix:
                count = int(parts[1])
                severity = "critical" if count > 100000 else "high" if count > 1000 else "medium"
                return {
                    "pwned": True,
                    "count": count,
                    "message": f"كلمة المرور ظهرت في {count:,} تسريب معروف",
                    "severity": severity,
                    "recommendation": "غيّر كلمة المرور فوراً، ولا تستخدمها في أي مكان آخر",
                }

        return {
            "pwned": False,
            "count": 0,
            "message": "كلمة المرور لم تظهر في قاعدة HIBP (آمنة حتى الآن)",
            "severity": "info",
        }
    except Exception as e:
        return {"error": str(e)}


# ============================================================================
# 2) Password Strength (using zxcvbn)
# ============================================================================
def analyze_password_strength(password):
    """تحليل قوة كلمة المرور باستخدام zxcvbn"""
    if not password:
        return {"error": "password is required"}

    if HAS_ZXCVBN:
        try:
            result = zxcvbn(password)
            score = result.get("score", 0)  # 0-4
            labels = ["very_weak", "weak", "medium", "strong", "very_strong"]
            return {
                "score": score,
                "score_label": labels[score] if 0 <= score <= 4 else "unknown",
                "guesses_log10": result.get("guesses_log10", 0),
                "crack_time_display": result.get("crack_times_display", {}).get("offline_slow_hashing_1e4_per_second", "N/A"),
                "feedback": result.get("feedback", {}),
                "engine": "zxcvbn",
            }
        except Exception as e:
            return {"error": f"zxcvbn failed: {e}"}

    # Fallback لو zxcvbn مش متاح
    score = 0
    if len(password) >= 12: score += 2
    elif len(password) >= 8: score += 1
    if re.search(r"[a-z]", password) and re.search(r"[A-Z]", password): score += 1
    if re.search(r"\d", password): score += 1
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): score += 1

    return {
        "score": min(4, score),
        "score_label": ["very_weak", "weak", "medium", "strong", "very_strong"][min(4, score)],
        "engine": "basic_fallback",
        "hint": "لتحليل أدق: pip install zxcvbn",
    }


# ============================================================================
# 3) HIBP Breaches (optional API key)
# ============================================================================
def check_email_hibp(email):
    if not HAS_REQUESTS:
        return {"error": "requests not installed"}
    if not EMAIL_REGEX.match(email):
        return {"error": "Invalid email format"}
    if not HIBP_API_KEY:
        return {
            "error": "HIBP_API_KEY not configured",
            "hint": "احصل على مفتاح من https://haveibeenpwned.com/API/Key",
            "skipped": True,
        }

    try:
        _log(f"Checking breaches for {email}...")
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
        headers = {"hibp-api-key": HIBP_API_KEY, "User-Agent": HIBP_USER_AGENT}
        r = requests.get(url, headers=headers, timeout=20)

        if r.status_code == 404:
            return {"email": email, "pwned": False, "count": 0, "breaches": []}
        if r.status_code == 401:
            return {"error": "Invalid HIBP API key"}
        if r.status_code == 429:
            return {"error": "Rate limit exceeded (retry in a few minutes)"}
        if r.status_code != 200:
            return {"error": f"HTTP {r.status_code}"}

        breaches = r.json()
        formatted = [{
            "name": b.get("Name"),
            "title": b.get("Title"),
            "domain": b.get("Domain"),
            "breach_date": b.get("BreachDate"),
            "pwn_count": b.get("PwnCount"),
            "data_classes": b.get("DataClasses", []),
            "is_verified": b.get("IsVerified"),
            "is_sensitive": b.get("IsSensitive"),
            "description": (b.get("Description") or "")[:200],
        } for b in breaches]

        severity = "critical" if any("Passwords" in b["data_classes"] for b in formatted) \
                   else "high" if len(formatted) > 3 else "medium"

        return {
            "email": email,
            "pwned": len(formatted) > 0,
            "count": len(formatted),
            "breaches": formatted,
            "severity": severity,
        }
    except Exception as e:
        return {"error": str(e)}


# ============================================================================
# 4) LeakCheck.io (optional API key)
# ============================================================================
def check_leakcheck(query, query_type="email"):
    if not HAS_REQUESTS:
        return {"error": "requests not installed"}
    if not LEAKCHECK_API_KEY:
        return {
            "error": "LEAKCHECK_API_KEY not configured",
            "hint": "احصل على مفتاح من https://leakcheck.io/api",
            "skipped": True,
        }

    try:
        _log(f"Querying LeakCheck for {query}...")
        url = f"https://leakcheck.io/api/v2/query/{query}"
        headers = {"X-API-Key": LEAKCHECK_API_KEY}
        params = {"type": query_type, "limit": 100}
        r = requests.get(url, headers=headers, params=params, timeout=25)

        if r.status_code == 404:
            return {"query": query, "found": False, "count": 0, "sources": []}
        if r.status_code == 401:
            return {"error": "Invalid LeakCheck API key"}
        if r.status_code == 429:
            return {"error": "Rate limit exceeded"}
        if r.status_code != 200:
            return {"error": f"HTTP {r.status_code}"}

        data = r.json()
        if not data.get("success"):
            return {"error": data.get("error", "Unknown LeakCheck error")}

        results = data.get("result", [])
        sources = list({r.get("source", {}).get("name", "Unknown") for r in results if r.get("source")})
        fields = list({k for r in results for k in r.keys() if k not in ("source",)})

        return {
            "query": query,
            "query_type": query_type,
            "found": len(results) > 0,
            "count": len(results),
            "sources": sources,
            "fields_exposed": fields,
            "severity": "critical" if any("password" in str(r).lower() for r in results) else "high" if len(results) > 5 else "medium",
        }
    except Exception as e:
        return {"error": str(e)}


# ============================================================================
# 5) Local Dump Search
# ============================================================================
def search_local_dump(file_path, query, max_results=50):
    if not os.path.exists(file_path):
        return {"error": "File not found"}
    if not query:
        return {"error": "query is required"}

    ext = Path(file_path).suffix.lower()
    if ext not in (".txt", ".csv", ".json", ".sql", ".log"):
        return {"error": f"Unsupported file type: {ext} (use .txt/.csv/.json/.sql/.log)"}

    if os.path.getsize(file_path) > MAX_LOCAL_FILE_SIZE:
        return {"error": "File too large (>500MB). Split it first."}

    query_lower = query.lower()
    matches = []
    total_lines = 0

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, line in enumerate(f, 1):
                total_lines += 1
                if query_lower in line.lower():
                    snippet = line.strip()[:300]
                    # إخفاء البيانات الحساسة في العرض
                    snippet = re.sub(r"(:\s*)[^\s,;\"]{6,}", r"\1[REDACTED]", snippet)
                    matches.append({
                        "line": line_no,
                        "snippet": snippet,
                        "match_type": "email" if "@" in query else "keyword",
                    })
                    if len(matches) >= max_results:
                        break
    except Exception as e:
        return {"error": str(e)}

    return {
        "file": os.path.basename(file_path),
        "query": query,
        "total_lines_scanned": total_lines,
        "matches_found": len(matches),
        "matches": matches,
        "truncated": len(matches) >= max_results,
    }


# ============================================================================
# 6) Unified Check
# ============================================================================
def _mask_query(query, query_type):
    """A password passed as the query is still a password."""
    text = str(query or "")
    if query_type != "password":
        return text
    if len(text) <= 6:
        return text[:1] + "..."
    return "%s...%s" % (text[:2], text[-2:])


def check_leaks(query, query_type="email", local_file=None):
    """الدالة الرئيسية"""
    result = {
        "query": query,
        "query_type": query_type,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "sources": {},
        "total_findings": 0,
        "risk_level": "none",
        "available_sources": [],
        "missing_sources": [],
        "disclaimer": "⚠️ للاستخدام على بياناتك أو البيانات المصرح بها فقط.",
    }

    # ===== Password =====
    if query_type == "password":
        pw_result = check_password_pwned(query)
        result["sources"]["hibp_pwned_passwords"] = pw_result
        result["available_sources"].append("hibp_pwned_passwords")
        if pw_result.get("pwned"):
            result["total_findings"] += 1

        strength = analyze_password_strength(query)
        result["sources"]["password_strength"] = strength
        result["available_sources"].append(f"password_strength_{strength.get('engine', 'unknown')}")

    # ===== Email =====
    elif query_type == "email":
        if not EMAIL_REGEX.match(query):
            return _contract.not_checked(
                tool="leak_monitor", target=_mask_query(query, query_type),
                reason="not an email address, and the query type is email",
                check="input", results={"sources": {}})

        email_result = check_email_hibp(query)
        result["sources"]["hibp_breaches"] = email_result
        if email_result.get("skipped"):
            result["missing_sources"].append("hibp_breaches")
        else:
            result["available_sources"].append("hibp_breaches")
            if email_result.get("pwned"):
                result["total_findings"] += email_result.get("count", 0)

        lc_result = check_leakcheck(query, "email")
        result["sources"]["leakcheck"] = lc_result
        if lc_result.get("skipped"):
            result["missing_sources"].append("leakcheck")
        else:
            result["available_sources"].append("leakcheck")
            if lc_result.get("found"):
                result["total_findings"] += lc_result.get("count", 0)

    # ===== Domain =====
    elif query_type == "domain":
        lc_result = check_leakcheck(query, "domain")
        result["sources"]["leakcheck"] = lc_result
        if lc_result.get("skipped"):
            result["missing_sources"].append("leakcheck")
        else:
            result["available_sources"].append("leakcheck")
            if lc_result.get("found"):
                result["total_findings"] += lc_result.get("count", 0)

    # ===== Username =====
    elif query_type == "username":
        lc_result = check_leakcheck(query, "username")
        result["sources"]["leakcheck"] = lc_result
        if lc_result.get("skipped"):
            result["missing_sources"].append("leakcheck")
        else:
            result["available_sources"].append("leakcheck")
            if lc_result.get("found"):
                result["total_findings"] += lc_result.get("count", 0)

    else:
        return _contract.not_checked(
            tool="leak_monitor", target=_mask_query(query, query_type),
            reason="unknown query type %s" % query_type, check="input",
            results={"sources": {}})

    # ===== Local file =====
    if local_file:
        local_result = search_local_dump(local_file, query)
        result["sources"]["local_dump"] = local_result
        if local_result.get("error"):
            result["missing_sources"].append("local_dump")
        else:
            result["available_sources"].append("local_dump")
            if local_result.get("matches_found"):
                result["total_findings"] += local_result.get("matches_found", 0)

    # ===== Sources that failed =====
    # A source that was tried and did not answer is not a source that found
    # nothing. It leaves the available list, its own entry says not_checked, and
    # the run cannot call itself clean while one of them is missing.
    failed = sorted(name for name, entry in result["sources"].items()
                    if isinstance(entry, dict) and entry.get("error")
                    and name not in result["missing_sources"])
    result["failed_sources"] = failed
    for name in failed:
        if name in result["available_sources"]:
            result["available_sources"].remove(name)
        entry = result["sources"].get(name)
        if isinstance(entry, dict):
            entry["source_status"] = "not_checked"

    # ===== Findings =====
    # The whole result was counts: total_findings was an integer, so a breached
    # address and a clean one produced the same shape of report and the engine
    # read nothing.
    findings = []
    sources = result["sources"]

    def add(title, severity, why, fix, evidence_label, evidence_text):
        findings.append(_contract.finding(
            title=title,
            severity=severity,
            kind=evidence_label,
            detail=evidence_text,
            checked="queried %s for the %s" % (evidence_label, query_type),
            evidence_items=[_contract.evidence("response", evidence_label, evidence_text)],
            why_it_matters=why,
            remediation=fix,
        ))

    if query_type == "password":
        pwned = sources.get("hibp_pwned_passwords") or {}
        if pwned.get("pwned"):
            add("Password appears in known breach data", "high",
                "The password is on a list that is tried against every service.",
                "Change it everywhere it is used, and use a manager.",
                "hibp_pwned_passwords",
                "%s appearance(s) in the breach corpus" % pwned.get("count", "some"))
    else:
        breaches = sources.get("hibp_breaches") or {}
        if breaches.get("pwned"):
            add("%s appears in %s known breach(es)" % (query_type, breaches.get("count", "?")),
                "medium",
                "The address or handle is in breach data, so it is on a list.",
                "Change reused passwords and turn on two-factor authentication.",
                "hibp_breaches", "count: %s" % breaches.get("count"))
        leakcheck = sources.get("leakcheck") or {}
        if leakcheck.get("found"):
            add("%s found in the leakcheck index" % query_type, "medium",
                "The identifier appears in a public leak index.",
                "Check what was exposed and rotate anything still in use.",
                "leakcheck", "count: %s" % leakcheck.get("count"))

    local = sources.get("local_dump") or {}
    if local.get("matches_found"):
        shown, note = _contract.cap_list(local.get("matches") or [], 10)
        add("%d match(es) for %s in the local dump" % (local["matches_found"], query_type),
            "high",
            "A local dump holding this identifier means it was in the source of that dump.",
            "Treat everything in the dump as compromised.",
            "local_dump", "; ".join(str(item) for item in shown) + ((" " + note) if note else ""))

    result["findings"] = findings
    result["summary"] = ("%s (%s): %d finding(s) from %d available source(s); %d source(s) "
                         "were not configured%s." % (
                             _mask_query(query, query_type), query_type, len(findings),
                             len(result["available_sources"]),
                             len(result["missing_sources"]),
                             "; %d did not answer" % len(failed) if failed else ""))
    result["status"] = ("completed" if result["available_sources"] else "not_checked")
    if result["status"] == "not_checked":
        reasons = []
        if result["missing_sources"]:
            reasons.append("not configured: %s" % ", ".join(result["missing_sources"]))
        if failed:
            reasons.append("did not answer: %s" % ", ".join(failed))
        result["error"] = "no source answered (%s)" % ("; ".join(reasons) or "no source tried")
    # A password typed as the query is a secret; it does not go into the report.
    result["query"] = _mask_query(query, query_type)

    # ===== Risk level =====
    tf = result["total_findings"]
    if tf >= 20: result["risk_level"] = "🔴 Critical"
    elif tf >= 5: result["risk_level"] = "🟠 High"
    elif tf > 0: result["risk_level"] = "🟡 Medium"
    elif failed:
        # "Clean" is a claim about every source, and one of them was never heard
        # from.
        result["risk_level"] = "⚪ Unknown (%d source(s) did not answer)" % len(failed)
    else: result["risk_level"] = "🟢 Clean"

    # ===== Scan ID =====
    result["scan_id"] = hashlib.sha256(
        f"{query}:{query_type}:{result['scan_time']}".encode()
    ).hexdigest()[:16]

    # ===== Warnings =====
    if result["missing_sources"]:
        result["warning"] = f"مصادر غير مفعّلة: {', '.join(result['missing_sources'])}. أضف مفاتيحها في .env لتفعيلها."

    return result


# ============================================================================
# CLI Entry
# ============================================================================
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps(_contract.not_checked(
            tool="leak_monitor", target=None,
            reason="usage: <query> [type] [local_file]", check="input"), indent=2))
        sys.exit(1)

    query = sys.argv[1]
    qtype = sys.argv[2] if len(sys.argv) > 2 else ("password" if len(query) < 20 and "@" not in query else "email")
    local_file = sys.argv[3] if len(sys.argv) > 3 else None

    _log("Checking: %s = %s" % (qtype, _mask_query(query, qtype)))
    try:
        result = check_leaks(query, qtype, local_file)
    except Exception as e:
        result = _contract.not_checked(
            tool="leak_monitor", target=_mask_query(query, qtype),
            reason="the check stopped: %s" % e, check="run")
    # The report the engine reads carries findings, diagnostics and a status; the
    # per-source detail stays in results.
    payload = _contract.report(
        tool="leak_monitor",
        target=result.get("query"),
        status=result.get("status", "completed"),
        summary=result.get("summary"),
        findings=result.get("findings") or [],
        results=result,
        diagnostics=[{"check": "source", "message": "%s is not configured" % name}
                     for name in result.get("missing_sources") or []]
                    + [{"check": "source",
                        "message": "%s did not answer: %s" % (
                            name,
                            str((result.get("sources", {}).get(name) or {}).get("error"))[:200])}
                       for name in result.get("failed_sources") or []],
        error=result.get("error"),
        extra={"version": "1.0.0"},
    )
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    sys.exit(0 if payload["status"] == "completed" else 1)
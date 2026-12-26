# -*- coding: utf-8 -*-
"""Why a run failed, in one sentence a researcher can act on.

A tool that fails says "the tool exited with an error" and leaves the reader to
open a log. The causes are not the same thing and they are not equally
fixable: a missing package is one pip install, a timeout is a bigger timeout or
a smaller job, a refused source is nothing the caller did, and a rejected
credential is the caller's to replace. This module names the cause and says the
sentence, so the result leads with it.

Nothing here runs a tool, changes a status or decides that a failed check was
clean. `not_checked` stays `not_checked`; a blocked source stays blocked.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

CATEGORIES = (
    "missing_dependency",
    "timeout",
    "source_blocked",
    "credentials",
    "not_checked",
    "non_zero_exit",
    "none",
)

# The module a script imports, and the package that installs it. A missing
# import is the most common failure and the one with the shortest fix, so the
# sentence names both.
MODULE_PACKAGES = {
    "yaml": "PyYAML",
    "dns": "dnspython",
    "bs4": "beautifulsoup4",
    "Crypto": "pycryptodome",
    "PIL": "Pillow",
    "jwt": "PyJWT",
    "OpenSSL": "pyOpenSSL",
    "cv2": "opencv-python",
    "requests": "requests",
    "lxml": "lxml",
    "paramiko": "paramiko",
    "scapy": "scapy",
    "tldextract": "tldextract",
    "whois": "python-whois",
    "geoip2": "geoip2",
    "shodan": "shodan",
    "censys": "censys",
    "wappalyzer": "python-Wappalyzer",
}

_MISSING_MODULE = re.compile(r"No module named ['\"]([^'\"]+)['\"]")

# A credential failure, not the word "credentials". A finding about CORS carries
# a field named allow_credentials, and matching that word made a successful scan
# claim its credentials had been rejected: the same class of wrongness as a
# false clean result.
_AUTH_PATTERNS = (
    re.compile(r"\b401\b"),
    re.compile(r"\bunauthorized\b"),
    re.compile(r"\bnot authorized\b"),
    re.compile(r"\bnot authenticated\b"),
    re.compile(r"\bunauthenticated\b"),
    re.compile(r"\bauthentication (?:failed|required|error)\b"),
    re.compile(r"\bauth(?:entication)? required\b"),
    re.compile(r"\binvalid (?:api[-_ ]?key|token|credentials?)\b"),
    re.compile(r"\b(?:api[-_ ]?key|token) (?:is )?(?:required|missing|expired|invalid)\b"),
    re.compile(r"\bno api[-_ ]?key\b"),
    re.compile(r"\bmissing (?:api[-_ ]?key|credentials?|token)\b"),
    re.compile(r"\bcredentials? (?:are |is )?(?:missing|required|rejected|invalid|expired)\b"),
    re.compile(r"\b(?:no|without) credentials\b"),
    re.compile(r"\bset [a-z0-9_]*api_key\b"),
    re.compile(r"\bset censys_api_id\b"),
    re.compile(r"\b403 forbidden\b.*\bauth"),
)

_BLOCK_MARKERS = (
    "403 forbidden",
    "429 too many requests",
    "too many requests",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway time-out",
    "504 gateway timeout",
    "access denied",
    "request blocked",
    "just a moment",
    "attention required",
    "captcha",
    "cloudflare",
    "unsupported use of",
)

# Lines that carry the cause, most specific first. A traceback frame is not one.
_CAUSE_PATTERNS = (
    re.compile(r"(?:^|\W)(?:error|exception|failed|failure|refused|denied|invalid|unable|"
               r"cannot|could not|couldn't|not found|no such|missing|required|timed out|"
               r"timeout|forbidden|unauthorized)(?:\W|$)", re.IGNORECASE),
)
_TRACEBACK_NOISE = (
    "Traceback (most recent call last)",
    "During handling of the above exception",
    "The above exception was the direct cause",
    "    ^",
)


def _lines(text: Optional[str]) -> List[str]:
    if not text:
        return []
    return [line.rstrip() for line in str(text).splitlines() if line.strip()]


def line_count(text: Optional[str]) -> int:
    return len(_lines(text))


# What a line that reports a failure looks like, as opposed to a progress line
# ("[*] scanning ..."). A section labelled "Error output" that holds only
# progress misleads in the same direction as a false clean result.
ERROR_LINE_MARKERS = (
    "traceback",
    "error",
    "exception",
    "failed",
    "failure",
    "refused",
    "timed out",
    "timeout",
    "denied",
    "forbidden",
    "unauthorized",
    "unable",
    "could not",
    "no such",
    "not found",
    "max retries exceeded",
    "bad gateway",
    "service unavailable",
    "too many requests",
    "rate limit",
    "429",
    "502",
    "503",
    "504",
)


def is_error_line(line: str) -> bool:
    lowered = str(line or "").strip().lower()
    if not lowered:
        return False
    if lowered.startswith("[*]") or lowered.startswith("[+]") or lowered.startswith("[i]"):
        return False
    return any(marker in lowered for marker in ERROR_LINE_MARKERS)


def error_count(text: Optional[str]) -> int:
    return sum(1 for line in _lines(text) if is_error_line(line))


def output_label(text: Optional[str]) -> str:
    """What a block of tool output should be called, by what it holds."""
    total = line_count(text)
    errors = error_count(text)
    if not total:
        return "Error output (0 lines)"
    if errors:
        return "Error output (%d lines, %d error%s)" % (
            total, errors, "" if errors == 1 else "s")
    return "Progress output (%d lines)" % total


def useful_line(stdout: Optional[str], stderr: Optional[str]) -> str:
    """The single most useful line the tool itself printed.

    The last line that reads like a cause wins, because a script usually prints
    its real error after the context. A traceback header or a bare caret is not
    a cause and never wins.
    """
    candidates: List[str] = []
    for line in _lines(stderr) + _lines(stdout):
        stripped = line.strip()
        if not stripped or stripped in _TRACEBACK_NOISE:
            continue
        if stripped.startswith('File "') or stripped.startswith("File '"):
            continue
        candidates.append(stripped)
    for pattern in _CAUSE_PATTERNS:
        matches = [line for line in candidates if pattern.search(line)]
        if matches:
            return _trim(matches[-1])
    return _trim(candidates[-1]) if candidates else ""


def _trim(text: str, limit: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def missing_module(text: Optional[str]) -> Optional[str]:
    match = _MISSING_MODULE.search(text or "")
    return match.group(1) if match else None


def _package_for(module: str) -> Optional[str]:
    if module in MODULE_PACKAGES:
        return MODULE_PACKAGES[module]
    root = module.split(".")[0]
    return MODULE_PACKAGES.get(root)


def _mentions(text: str, markers) -> Optional[str]:
    lowered = text.lower()
    for marker in markers:
        if marker in lowered:
            return marker
    return None


def _auth_marker(text: str) -> Optional[str]:
    lowered = str(text or "").lower()
    for pattern in _AUTH_PATTERNS:
        match = pattern.search(lowered)
        if match:
            return match.group(0)
    return None


# A target that answers 403 (or 429, or a 5xx) is not a tool that failed: the
# check ran and the target refused it, which is a fact about the target. The
# markers above need a phrase; a scanner often prints only the status, so the
# status is read where a word beside it says it is a status and nowhere else -
# a bare "403" in a byte count or a port number is not a refusal.
_STATUS_CONTEXT = re.compile(
    r"(?:HTTP(?:/\d(?:\.\d)?)?|status(?:[ _-]?code)?|response|returned|answered|got|code)"
    r"\s*[:=]?\s*(401|403|429|500|502|503|504)\b", re.IGNORECASE)
_STATUS_NAMED = re.compile(
    r"\b(401|403|429|500|502|503|504)\s+(?:Forbidden|Unauthorized|Too Many Requests|"
    r"Internal Server Error|Bad Gateway|Service Unavailable|Gateway Time-?out)\b",
    re.IGNORECASE)


def target_refused(text: Optional[str]) -> Optional[int]:
    """The status a target answered with, when the output says a status at all."""
    if not text:
        return None
    match = _STATUS_CONTEXT.search(text) or _STATUS_NAMED.search(text)
    if not match:
        return None
    try:
        return int(match.group(1))
    except (TypeError, ValueError):
        return None


def _http_status(text: str) -> Optional[int]:
    for code in (429, 502, 503, 504, 403, 401, 500):
        if str(code) in text:
            return code
    return None


def diagnose(*, tool: Optional[Dict[str, Any]] = None, status: str = "ok",
             exit_code: Optional[int] = None, stdout: Optional[str] = None,
             stderr: Optional[str] = None, parsed: Optional[Dict[str, Any]] = None,
             missing_dependency: Optional[str] = None,
             timeout_seconds: Optional[int] = None) -> Dict[str, Any]:
    """The cause of a failure, and the sentence that names it.

    `category` is `none` for a run that did not fail. `message` is always a
    sentence with the cause in it, never "the tool exited with an error".
    """
    parsed = parsed if isinstance(parsed, dict) else {}
    name = (tool or {}).get("id") or "the tool"
    combined = "\n".join(filter(None, [stderr or "", stdout or ""]))
    cause_line = useful_line(stdout, stderr)

    module = missing_dependency or missing_module(stderr) or missing_module(stdout) \
        or missing_module(parsed.get("error"))
    if module:
        package = _package_for(module)
        install = (" (package %s)" % package) if package and package != module else ""
        return {
            "category": "missing_dependency",
            "message": "Missing dependency: %s needs the Python module '%s'%s, which is not "
                       "installed here." % (name, module, install),
            "detail": cause_line,
            "hint": ("Install %s." % (package or module)) if package or module else "",
        }

    if status == "timeout":
        waited = timeout_seconds if timeout_seconds else parsed.get("timeout_seconds")
        when = ("after %ss" % waited) if waited else "before it finished"
        return {
            "category": "timeout",
            "message": "Timed out %s: %s did not finish, so nothing it printed is a result."
                       % (when, name),
            "detail": cause_line,
            "hint": "Raise the timeout, or run it against a smaller target.",
        }

    # A run that finished cleanly cannot be diagnosed as a credential failure
    # from its own result body: a finding about a 401 endpoint, or a field named
    # allow_credentials, is a fact about the target, not about this tool.
    finished_cleanly = (
        status in ("ok", "partial")
        and exit_code in (None, 0)
        and not (parsed or {}).get("error")
    )
    credential_text = (stderr or "") if finished_cleanly else combined
    if credential_text:
        auth_marker = _auth_marker(credential_text)
        if auth_marker:
            return {
                "category": "credentials",
                "message": "Credentials are missing or were rejected: %s."
                           % (_trim(cause_line) or auth_marker),
                "detail": cause_line,
                "hint": "Set the key this tool needs, or use a source that needs none.",
            }
    reported_findings = any(
        isinstance(parsed.get(key), list) and parsed.get(key)
        for key in ("findings", "vulnerabilities", "issues", "alerts", "observations")
    )
    # A tool that finished cleanly and reported findings was not blocked by its
    # source; a finding about a 403 route is a fact about the target. Only its
    # error stream can still say otherwise.
    block_text = (stderr or "") if (finished_cleanly and reported_findings) else combined
    if block_text:
        block_marker = _mentions(block_text, _BLOCK_MARKERS)
        if block_marker:
            code = _http_status(block_text)
            refusal = ("HTTP %d" % code) if code else block_marker
            # A status in the output means the target answered and refused; the
            # sentence says that, rather than "could not read it", which reads as
            # something wrong on this side of the wire.
            answered = _http_status(block_text) is not None
            return {
                "category": "source_blocked",
                "message": ("The target refused the request (%s): %s reached it and was "
                            "turned away, which is not the same as finding nothing."
                            % (refusal, name)) if answered else
                           ("The source refused the request (%s): %s could not read it, "
                            "which is not the same as finding nothing." % (refusal, name)),
                "detail": cause_line,
                "hint": "Nothing to fix on this side; the provider blocked the request.",
            }

    if status == "not_checked" or parsed.get("status") == "not_checked" or parsed.get("error"):
        sentence = _trim(str(parsed.get("error") or parsed.get("message") or ""))
        if not sentence:
            sentence = cause_line or "the tool reported that it could not run the check"
        return {
            "category": "not_checked",
            "message": "Not checked: %s." % sentence.rstrip("."),
            "detail": cause_line,
            "hint": "",
        }

    # Before a failed run is called a tool failure: if its output carries the
    # status the target answered with, the check ran and the target refused it.
    # A tool that could not start never reached a target and prints no status,
    # so it still falls through to non_zero_exit.
    if status in ("error", "failed") or (exit_code not in (None, 0)):
        refused = target_refused(combined)
        if refused:
            return {
                "category": "source_blocked",
                "message": "The target refused the request (HTTP %d): %s reached it and "
                           "was turned away, which is not the same as finding nothing."
                           % (refused, name),
                "detail": cause_line,
                "hint": "Nothing to fix on this side; the target answered and refused.",
            }
    if status in ("error", "failed") or (exit_code not in (None, 0)):
        code = exit_code if exit_code is not None else parsed.get("exit_code")
        if cause_line:
            return {
                "category": "non_zero_exit",
                "message": "%s failed with exit code %s: %s"
                           % (name, code if code is not None else "unknown", cause_line),
                "detail": cause_line,
                "hint": "",
            }
        return {
            "category": "non_zero_exit",
            "message": "%s exited with code %s and printed nothing that says why. "
                       "Open its error output below." % (name, code if code is not None else "unknown"),
            "detail": "",
            "hint": "",
        }

    return {"category": "none", "message": "", "detail": "", "hint": ""}


def summary_line(*, findings: List[Dict[str, Any]], status: str = "ok",
                 diagnosis: Optional[Dict[str, Any]] = None,
                 subject: str = "the tool", state: Optional[str] = None,
                 state_message: Optional[str] = None,
                 diagnostics: Optional[List[Dict[str, str]]] = None) -> str:
    """The first line of a result: status, then what happened, in one sentence."""
    diagnosis = diagnosis or {}
    category = diagnosis.get("category") or "none"
    if state == "nothing_to_scan":
        return state_message or "Nothing to scan: no host was found, so no check ran."
    if category in ("missing_dependency", "timeout", "source_blocked", "credentials",
                    "non_zero_exit", "not_checked"):
        prefix = "Not checked" if category == "not_checked" else "Failed"
        return "%s: %s" % (prefix, diagnosis.get("message") or "")
    if status == "partial":
        return "Partial: some of %s did not finish. %s" % (
            subject, _counts(findings) or "No findings from the parts that ran.")
    if findings:
        return _counts(findings)
    if diagnostics:
        first = str((diagnostics[0] or {}).get("message") or "").strip()
        more = len(diagnostics) - 1
        extra = (" (+%d more)" % more) if more else ""
        return ("The check did not complete: %s%s. That is not a finding, and it is "
                "not a clean result." % (first.rstrip("."), extra))
    return "No findings: %s ran and reported nothing to submit." % subject


def no_findings_line(*, findings: List[Dict[str, Any]],
                     diagnostics: Optional[List[Dict[str, Any]]] = None,
                     diagnosis: Optional[Dict[str, Any]] = None,
                     state: Optional[str] = None,
                     subject: str = "the tool") -> Optional[str]:
    """The sentence under an empty finding list, decided by the run's state.

    One function, so the three surfaces cannot disagree: a run that could not
    complete must never carry the clean sentence, and a run that failed before
    reporting carries no clean line at all.

    Returns None when there is nothing to add: findings exist (the cards speak),
    the run failed (the summary is the failure sentence), or no check started
    (the summary is the state sentence).
    """
    if findings:
        return None
    if state == "nothing_to_scan":
        return None
    category = (diagnosis or {}).get("category") or "none"
    if category not in ("none", "not_checked"):
        return None
    if diagnostics:
        count = len(diagnostics)
        return ("No findings. %d check%s could not complete and %s listed above, so this "
                "is not a clean result." % (
                    count, "" if count == 1 else "s", "is" if count == 1 else "are"))
    if category == "not_checked":
        return None
    return "No findings: %s ran and reported nothing to submit." % subject


def _counts(findings: List[Dict[str, Any]]) -> str:
    total = len(findings or [])
    if not total:
        return ""
    counts: Dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("severity") or "info").lower()
        counts[severity] = counts.get(severity, 0) + 1
    order = ("critical", "high", "medium", "low", "info")
    parts = ["%d %s" % (counts[name], name) for name in order if counts.get(name)]
    return "%d %s: %s." % (total, "finding" if total == 1 else "findings", ", ".join(parts))

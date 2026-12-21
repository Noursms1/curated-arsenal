# CATEGORY: Web
# -*- coding: utf-8 -*-
"""Run nuclei's own templates against a host, and report what matched.

nuclei is a template engine, not a verdict. Each template is a request (or a
chain of them) with matchers attached, so a match is the claim its author wrote,
and the useful part of a run is the exchange that made it fire. This wrapper
adds the part Arsenal needs around that:

  * nuclei is started as a child of this process, which the runner started, so
    the argv, the sandbox, the scrubbed environment and the wall clock are the
    runner's. It does not open a second, laxer path to the network of its own;
  * no target ever becomes an argument. Each one is normalised, checked for
    whitespace and control characters, and written to a list file, so a target
    cannot arrive as a flag or as a second line in that file;
  * the request and the response nuclei recorded for a match are kept, because
    that pair is what turns a template match into an exchange this catalogue can
    call evidence;
  * a target that never answers, a run that was cut short, a template set that
    loaded nothing and a binary that is not installed are each reported as not
    checked. "No findings" is only ever said about a host that answered.

Limits, declared: it runs whatever templates it is given and cannot say what
those templates cover; it counts the one plain request it sends per target, not
the ones nuclei sends; it does not validate a match, so a template firing on a
reflected string is a template that fired; and interactsh is off, so a blind
template cannot be proven from here.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

TOOL = "nuclei_scan"

# The runner's own wall clock is 60s by default and 300s at its maximum
# (engine.runner). This tool has to stop its child and report before that, or the
# runner kills this process and leaves nuclei running with nothing to say. So the
# default sits under the runner's default, and the flag is capped under its
# maximum.
NUCLEI_TIMEOUT = 45
MAX_TIMEOUT = 240
DEFAULT_RATE_LIMIT = 50
MAX_RATE_LIMIT = 150
DEFAULT_TIMEOUT_PER_REQUEST = 10
MAX_TIMEOUT_PER_REQUEST = 30
MAX_TARGETS = 25

# The headers a program requires. The runner installs them for the tool's own
# requests by patching http.client (engine.program_headers), and that patch is
# what covers every Python tool in the catalogue. nuclei is a Go binary with its
# own client, so the patch never reaches it: the same environment carries the
# requirement, and it becomes -H here. Without this the tool most likely to make
# the most requests is the one that would arrive unidentified.
HEADERS_ENV = "ARSENAL_PROGRAM_HEADERS"
HANDLE_ENV = "ARSENAL_HACKERONE_HANDLE"
HACKERONE_HEADER = "HackerOne"
MAX_HEADERS = 16
_HEADER_UNSAFE = re.compile(r"[\r\n\x00]")
MAX_FINDINGS = 200
MAX_TARGET_LENGTH = 2048
MAX_EXCERPT = 400
PROBE_TIMEOUT = 10

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
# nuclei's own vocabulary has an "unknown" level; the catalogue's four do not. A
# template that never stated a level is reported at the lowest one rather than at
# a level nobody claimed.
SEVERITY_FOR_CONTRACT = {"unknown": "info"}

_ALLOWED_PROTOCOLS = ("http://", "https://")
_DEFAULT_TEMPLATES_DIR = os.path.join(os.path.expanduser("~"), "nuclei-templates")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# A target is a host, an address or a URL. Whitespace is how a second line gets
# into a list file, and a control character is how a flag gets forged, so neither
# is accepted anywhere in one.
_FORBIDDEN_IN_TARGET = re.compile(r"[\s\x00-\x1f\x7f]")
_LOADED_TEMPLATES = re.compile(r"Templates loaded for current scan:\s*(\d+)")
_LOADED_TARGETS = re.compile(r"Targets loaded for current scan:\s*(\d+)")
_COMPLETED = "Scan completed in"
_PROBE_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")


# --------------------------------------------------------------------------
# The binary
# --------------------------------------------------------------------------
def nuclei_path():
    return shutil.which("nuclei") or shutil.which("nuclei.exe")


def nuclei_available():
    return nuclei_path() is not None


def _plain(text):
    """nuclei's own line without its colour and its level tag."""
    return re.sub(r"^\[[A-Z]{3}\]\s*", "", _ANSI.sub("", text)).strip()


def nuclei_version(timeout=10):
    """The first line of `nuclei -version`, without colour, or nothing."""
    path = nuclei_path()
    if not path:
        return None
    try:
        proc = subprocess.run([path, "-version"], capture_output=True, text=True,
                              timeout=timeout)
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        line = _plain(output.splitlines()[0]) if output else ""
        return line[:120] or None
    except Exception:  # noqa: BLE001 - a version is a courtesy, never a failure
        return None


# --------------------------------------------------------------------------
# Targets
# --------------------------------------------------------------------------
def _normalize_target(target):
    """One target as a URL, or None when it is not one.

    A bare host gets https. Anything carrying whitespace, a control character or
    a length no host has is refused here rather than written into the list file,
    because the list file is line-delimited and a newline in a target is a second
    target nobody asked for.
    """
    if not isinstance(target, str):
        return None
    value = target.strip()
    if not value or len(value) > MAX_TARGET_LENGTH:
        return None
    if _FORBIDDEN_IN_TARGET.search(value):
        return None
    # A value that already names a scheme is kept only when the scheme is one
    # nuclei speaks. Prepending https to anything else produced
    # "https://file:///etc/passwd", which is not a host and not a refusal either.
    if "://" in value and not value.lower().startswith(_ALLOWED_PROTOCOLS):
        return None
    if not value.lower().startswith(_ALLOWED_PROTOCOLS):
        value = "https://" + value
    if not value.lower().startswith(_ALLOWED_PROTOCOLS):
        return None
    return value


def _normalize_targets(targets):
    if isinstance(targets, str):
        targets = [targets]
    result, seen = [], set()
    for target in targets or []:
        normalized = _normalize_target(target)
        if normalized and normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


# --------------------------------------------------------------------------
# Does the host answer at all
# --------------------------------------------------------------------------
def probe_target(url, timeout=PROBE_TIMEOUT):
    """One plain request, to learn whether anything is listening.

    A template set run against a host that refuses every connection produces no
    match and no error, which is indistinguishable from a clean host if nobody
    asks first. So the tool asks first: a connection-level failure means the
    templates had nothing to talk to, and an HTTP status - any status, including
    403 - means the host answered and the run is worth making.

    This is also the one request this tool can honestly count.
    """
    request = urllib.request.Request(url, headers={"User-Agent": _PROBE_UA})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return {"url": url, "answered": True, "status": response.status,
                    "reason": ""}
    except urllib.error.HTTPError as exc:
        # A 403 or a 500 is an answer. The host is there.
        return {"url": url, "answered": True, "status": exc.code, "reason": ""}
    except urllib.error.URLError as exc:
        return {"url": url, "answered": False, "status": None,
                "reason": str(getattr(exc, "reason", exc))[:200]}
    except (socket.timeout, TimeoutError) as exc:
        return {"url": url, "answered": False, "status": None,
                "reason": "timed out after %ss (%s)" % (timeout, exc)}
    except Exception as exc:  # noqa: BLE001 - any failure here is "no answer"
        return {"url": url, "answered": False, "status": None, "reason": str(exc)[:200]}


# --------------------------------------------------------------------------
# What nuclei printed
# --------------------------------------------------------------------------
def _cap(text, limit=MAX_EXCERPT):
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    text = text.replace("\r\n", "\n")
    return text if len(text) <= limit else text[:limit]


def _severity_of(info):
    severity = str((info or {}).get("severity") or "unknown").strip().lower()
    return severity if severity in VALID_SEVERITIES else "unknown"


def _parse_nuclei_jsonl(output):
    """Every match nuclei printed, deduplicated and ordered by severity.

    One template can fire on one URL more than once (a redirect chain, two
    matchers), and the caller wants the finding, not the repetitions. The pair
    nuclei recorded travels with the entry: without it a match is a sentence.
    """
    findings, seen = [], set()
    for line in (output or "").splitlines():
        if not line.strip().startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        info = data.get("info") or {}
        template_id = data.get("template-id") or data.get("templateID") or ""
        matched = data.get("matched-at") or data.get("matched") or data.get("url") or ""
        host = data.get("host") or ""
        key = (template_id, matched, host)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            {
                "template_id": template_id,
                "template_name": info.get("name", ""),
                "severity": _severity_of(info),
                "type": data.get("type", ""),
                "host": host,
                "matched_at": matched,
                "matcher_name": data.get("matcher-name", ""),
                "extracted_results": list(data.get("extracted-results") or [])[:5],
                "description": (info.get("description") or "")[:MAX_EXCERPT],
                "reference": list(info.get("reference") or [])[:5],
                "tags": list(info.get("tags") or [])[:10],
                "curl_command": _cap(data.get("curl-command"), 300),
                "timestamp": data.get("timestamp", ""),
                # The exchange, which is the whole reason a match is worth
                # recording. Capped, and never the encoded template: that is the
                # template's own bytes re-sent as base64, and it says nothing
                # about the target.
                "request": _cap(data.get("request")),
                "response": _cap(data.get("response")),
            }
        )
    findings.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 9))
    return findings


def _stats_from(stderr):
    """nuclei's own counters, from the last stats line it printed.

    `-stats-json` writes one JSON object per interval, cumulative, and the last
    one is the run's total: requests sent, requests that errored, matches. A run
    shorter than the interval prints none, and then these numbers are simply not
    known - which is said, not filled in with zero.
    """
    last = None
    for line in (stderr or "").splitlines():
        line = line.strip()
        if not line.startswith("{") or '"requests"' not in line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            last = data
    if last is None:
        return None
    out = {}
    for key in ("requests", "errors", "matched", "total", "hosts"):
        try:
            out[key] = int(last.get(key))
        except (TypeError, ValueError):
            out[key] = None
    return out


def _loaded(stderr, pattern):
    """The last count nuclei printed for what it loaded, or None."""
    found = None
    for match in pattern.finditer(stderr or ""):
        try:
            found = int(match.group(1))
        except (TypeError, ValueError):
            continue
    return found


# --------------------------------------------------------------------------
# The command
# --------------------------------------------------------------------------
def _required_headers(environ=None):
    """The headers this run has to send, from the environment the runner gave it.

    Two sources, and they are separate things a program can ask for: the block a
    program requires (ARSENAL_PROGRAM_HEADERS, the same JSON the bootstrap in the
    sandbox reads) and the HackerOne handle (ARSENAL_HACKERONE_HANDLE), which is
    the "HackerOne: <handle>" header. A handle the block already carries is not
    duplicated.
    """
    environ = os.environ if environ is None else environ
    headers = {}
    raw = (environ.get(HEADERS_ENV) or "").strip()
    if raw:
        try:
            loaded = json.loads(raw)
        except ValueError:
            loaded = None
        if isinstance(loaded, dict):
            for name, value in loaded.items():
                text = str(name or "").strip()
                if text:
                    headers[text] = str(value if value is not None else "")
    handle = (environ.get(HANDLE_ENV) or "").strip()
    if handle:
        headers.setdefault(HACKERONE_HEADER, handle)
    return headers


def _header_args(headers):
    """nuclei's -H arguments, and the names refused rather than sent.

    A value with a newline in it would end the header and start another, so it is
    refused here rather than passed and hoped about. The count is capped because
    argv is the runner's, and 32 tokens is what it allows.
    """
    args = []
    refused = []
    for name, value in (headers or {}).items():
        text = str(name or "").strip()
        if (not text or ":" in text or _HEADER_UNSAFE.search(text)
                or _HEADER_UNSAFE.search(str(value or ""))):
            refused.append(text or "<empty>")
            continue
        if len(args) // 2 >= MAX_HEADERS:
            refused.append(text)
            continue
        args += ["-H", "%s: %s" % (text, value)]
    return args, refused


def _build_cmd(binary, targets_file, severity=None, tags=None,
               rate_limit=DEFAULT_RATE_LIMIT,
               timeout_per_request=DEFAULT_TIMEOUT_PER_REQUEST, templates=None,
               headers=None):
    """nuclei's argv, built here and nowhere else.

    Every value that reaches it is an int this module bounded, a path this module
    checked, or a template/severity/tag name the caller passed - and the targets
    are in a file, never on the command line. interactsh is off: a blind template
    would otherwise make the target call out to a third-party host, which is a
    request the program never agreed to receive.

    `-silent` is deliberately absent. It suppresses nuclei's own load and
    completion lines along with the noise, and those lines are how this tool can
    tell a run that scanned from a run that loaded nothing.
    """
    command = [
        binary, "-list", targets_file, "-jsonl", "-no-color",
        "-rate-limit", str(int(rate_limit)),
        "-timeout", str(int(timeout_per_request)),
        "-no-interactsh", "-disable-update-check",
        "-stats-json", "-stats-interval", "1",
    ]
    if severity:
        command += ["-severity", ",".join([severity] if isinstance(severity, str) else severity)]
    if tags:
        command += ["-tags", ",".join([tags] if isinstance(tags, str) else tags)]
    if templates:
        command += ["-t", templates]
    header_args, _refused = _header_args(headers)
    command += header_args
    return command


def _version_label(version):
    """nuclei's version, without the words around it, for a one-line summary."""
    text = str(version or "").strip()
    if not text:
        return "unknown version"
    if ":" in text:
        text = text.split(":", 1)[1].strip()
    return text or "unknown version"


def _templates_dir():
    """nuclei's default template directory, when the host has one installed."""
    return _DEFAULT_TEMPLATES_DIR if os.path.isdir(_DEFAULT_TEMPLATES_DIR) else None


def _kill(process):
    """Stop nuclei and anything it started.

    nuclei runs its own workers, so killing the process alone leaves children
    holding the sockets. It was started in a session of its own, so the group is
    the thing to kill.
    """
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except Exception:  # noqa: BLE001 - already gone, or not a group leader
        try:
            process.kill()
        except Exception:  # noqa: BLE001
            pass


def run_nuclei(targets, severity=None, tags=None, rate_limit=DEFAULT_RATE_LIMIT,
               timeout=NUCLEI_TIMEOUT, timeout_per_request=DEFAULT_TIMEOUT_PER_REQUEST,
               templates=None, progress=None, stop_event=None):
    """Run one nuclei pass. Returns what happened, never raises for a tool failure.

    The result says what ran and what did not: `timed_out` is set when the wall
    clock stopped the run, `errors` carries the reason a run could not happen at
    all, and `findings` is only ever what nuclei actually printed.
    """
    started = time.time()
    result = {
        "available": nuclei_available(),
        "version": None,
        "findings": [],
        "count": 0,
        "severity_counts": {},
        "targets": [],
        "errors": [],
        "elapsed": 0.0,
        "cancelled": False,
        "timed_out": False,
        "exit_code": None,
        "templates": templates or None,
        "templates_loaded": None,
        "targets_loaded": None,
        "completed": False,
        "stats": None,
        "stderr_tail": "",
        "bounded": {
            "timeout_seconds": int(timeout),
            "timeout_per_request_seconds": int(timeout_per_request),
            "rate_limit_per_second": int(rate_limit),
            "max_targets": MAX_TARGETS,
        },
    }
    if not result["available"]:
        result["errors"].append(
            "the nuclei binary is not installed on this host, so no template ran"
        )
        return result
    result["version"] = nuclei_version()
    normalized = _normalize_targets(targets)
    result["targets"] = normalized
    if not normalized:
        result["errors"].append(
            "no valid target: a target must be a host, an address or an http(s) URL, "
            "with no whitespace in it"
        )
        return result
    if len(normalized) > MAX_TARGETS:
        result["errors"].append(
            "too many targets: %d were given and this tool runs %d in one pass"
            % (len(normalized), MAX_TARGETS)
        )
        return result
    templates = templates or _templates_dir()
    if not templates:
        # Without a template set nuclei has nothing to ask, and left alone it
        # downloads one from the internet on first use. A scan that silently
        # fetches a corpus is a scan whose scope nobody agreed to, so it stops
        # here and says so instead.
        result["errors"].append(
            "no templates: nuclei needs a template set, and neither --templates nor "
            "%s is present on this host" % _DEFAULT_TEMPLATES_DIR
        )
        return result
    result["templates"] = templates
    headers = _required_headers()
    _args, refused_headers = _header_args(headers)
    # What identified this run's traffic, by name and by value: a report has to
    # be able to show the header it says the traffic carried.
    result["headers_sent"] = {name: value for name, value in sorted(headers.items())
                              if name not in refused_headers}
    if refused_headers:
        result["headers_refused"] = sorted(refused_headers)
        result["errors"].append(
            "these required headers could not be sent: %s" % ", ".join(sorted(refused_headers))
        )
    temp_path = None
    process = None
    try:
        fd, temp_path = tempfile.mkstemp(prefix="arsenal_nuclei_", suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(normalized))
        process = subprocess.Popen(
            _build_cmd(nuclei_path(), temp_path, severity, tags, rate_limit,
                       timeout_per_request, templates, headers=headers),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="ignore",
            # A session of its own, so the whole tree can be stopped at once.
            start_new_session=True,
        )
        stdout, stderr = process.communicate(timeout=timeout)
        result["exit_code"] = process.returncode
        if stop_event and stop_event.is_set():
            result["cancelled"] = True
        result["findings"] = _parse_nuclei_jsonl(stdout)
        clean_err = _ANSI.sub("", stderr or "")
        result["stats"] = _stats_from(clean_err)
        result["templates_loaded"] = _loaded(clean_err, _LOADED_TEMPLATES)
        result["targets_loaded"] = _loaded(clean_err, _LOADED_TARGETS)
        result["completed"] = _COMPLETED in clean_err
        if clean_err.strip():
            result["stderr_tail"] = _cap(
                "\n".join(line for line in clean_err.strip().splitlines()
                          if line.startswith(("[ERR]", "[WRN]", "[FTL]"))), 300)
        if process.returncode not in (0, None) and not result["findings"]:
            reason = result["stderr_tail"] or (
                "nuclei exited %s without saying why" % process.returncode)
            result["errors"].append(reason)
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        result["errors"].append(
            "the run was stopped after %ss: the templates that had not run by then are "
            "unknown, so this is not a clean result" % int(timeout)
        )
        if process is not None:
            _kill(process)
            try:
                process.communicate(timeout=5)
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001 - a wrapper never raises at the runner
        result["errors"].append("nuclei could not be run: %s" % exc)
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
    result["count"] = len(result["findings"])
    for finding in result["findings"]:
        level = finding["severity"]
        result["severity_counts"][level] = result["severity_counts"].get(level, 0) + 1
    result["elapsed"] = round(time.time() - started, 2)
    if progress:
        progress.update(100)
    return result


def scan_with_nuclei(job, params):
    """The entry point a job runner calls. Kept so a queued job keeps working."""
    params = params or {}
    return run_nuclei(
        params.get("targets") or [],
        severity=params.get("severity"),
        tags=params.get("tags"),
        rate_limit=int(params.get("rate_limit", DEFAULT_RATE_LIMIT)),
        timeout=int(params.get("timeout", NUCLEI_TIMEOUT)),
        timeout_per_request=int(params.get("timeout_per_request",
                                          DEFAULT_TIMEOUT_PER_REQUEST)),
        templates=params.get("templates"),
        progress=params.get("_progress"),
        stop_event=params.get("_stop_event"),
    )


# --------------------------------------------------------------------------
# The report
# --------------------------------------------------------------------------
def _evidence_for(finding):
    """The exchange, then the two readings a person checks a match against."""
    items = []
    if finding.get("request"):
        items.append(_contract.evidence("request", "the request nuclei sent",
                                        finding["request"]))
    if finding.get("response"):
        items.append(_contract.evidence("response", "the answer it matched on",
                                        finding["response"]))
    if finding.get("curl_command"):
        items.append(_contract.evidence("command", "the same request as curl",
                                        finding["curl_command"]))
    if finding.get("extracted_results"):
        items.append(_contract.evidence("extracted", "what the matcher extracted",
                                        ", ".join(str(item) for item in
                                                  finding["extracted_results"][:5])))
    return items


def _finding(finding):
    name = finding.get("template_name") or finding.get("template_id") or "a template"
    where = finding.get("matched_at") or finding.get("host") or "the target"
    detail = finding.get("description") or "The template matched; its own description is empty."
    return _contract.finding(
        title="%s: %s" % (name, where),
        severity=SEVERITY_FOR_CONTRACT.get(finding["severity"], finding["severity"]),
        # A template match is a claim by the template's author. It is reported as
        # tentative because this tool did not establish the impact, whatever the
        # template's own level says.
        confidence="tentative",
        kind="nuclei_template",
        detail="%s Template %s reported %s severity at %s."
               % (detail, finding.get("template_id") or "unknown",
                  finding["severity"], where),
        checked="template %s matched %s" % (finding.get("template_id") or "?", where),
        evidence_items=_evidence_for(finding),
        why_it_matters=(
            "A matched template is a starting point for a person: the exchange is "
            "recorded above, and whether it is a vulnerability depends on what the "
            "matched string means for this application."
        ),
    )


def _results_block(result, probes):
    stats = result.get("stats") or {}
    return {
        "nuclei_version": result.get("version"),
        "templates": result.get("templates"),
        "templates_loaded": result.get("templates_loaded"),
        "targets": result.get("targets") or [],
        "targets_loaded": result.get("targets_loaded"),
        "probe": probes,
        "count": result.get("count", 0),
        "severity_counts": result.get("severity_counts") or {},
        "elapsed_seconds": result.get("elapsed"),
        "timed_out": bool(result.get("timed_out")),
        "completed": bool(result.get("completed")),
        "exit_code": result.get("exit_code"),
        "bounded": result.get("bounded") or {},
        # Two different numbers, kept apart: the one request this tool sent per
        # target, which it counted, and what nuclei reported sending, which it
        # reported. Neither is the other, and a zero here is not silence.
        "requests_sent": _contract.requests_sent(),
        # The headers this run's traffic carried, by name and value. A report
        # that says the traffic was identified has to be able to show what
        # identified it.
        "headers_sent": dict(result.get("headers_sent") or {}),
        "headers_refused": list(result.get("headers_refused") or []),
        "nuclei_requests": stats.get("requests"),
        "nuclei_errors": stats.get("errors"),
        "nuclei_stats_note": (
            "nuclei's own counters, from its last stats line; absent when the run was "
            "shorter than the one-second interval"
            if stats else
            "nuclei printed no stats line: the run was shorter than its one-second "
            "interval, so how many requests it sent is not known"
        ),
    }


def _report_for(result, targets, probes):
    """The contract report for one run: what ran, what it found, what it could not do."""
    target = (targets or [None])[0]
    results = _results_block(result, probes)
    silent = [probe for probe in probes if not probe.get("answered")]
    if not result.get("available"):
        return _contract.not_checked(
            tool=TOOL, target=target,
            reason=result["errors"][0] if result.get("errors") else "nuclei is not installed",
            check="nuclei binary", results=results,
        )
    if result.get("errors") and not result.get("findings"):
        # Nothing ran, or nothing ran to completion. Either way nothing was
        # established, and the report says which.
        reason = "; ".join(result["errors"])[:500]
        payload = _contract.not_checked(tool=TOOL, target=target, reason=reason,
                                        check="nuclei run", results=results)
        payload["diagnostics"] = [{"check": "nuclei run", "message": reason}]
        return payload
    findings = [_finding(item) for item in (result.get("findings") or [])][:MAX_FINDINGS]
    notes = []
    if silent:
        notes.append(
            "%s did not answer a plain request (%s), so the templates had nothing to "
            "talk to there" % (", ".join(probe["url"] for probe in silent),
                               silent[0].get("reason") or "no answer")
        )
    if result.get("timed_out"):
        notes.append("the run was stopped at its wall clock, so the templates that had "
                     "not run are unknown")
    if result.get("templates_loaded") == 0:
        notes.append("nuclei loaded no template, so nothing was asked")
    stats = result.get("stats") or {}
    if (not findings and stats.get("requests") and stats.get("matched") == 0
            and (stats.get("errors") or 0) >= stats["requests"]):
        notes.append(
            "every request nuclei sent failed (%s of %s), so its silence is not a "
            "clean result" % (stats.get("errors"), stats.get("requests"))
        )
    if result.get("count", 0) > len(findings):
        notes.append("%d of %d matches are reported; the rest are in the count"
                     % (len(findings), result["count"]))
    diagnostics = [{"check": "nuclei run", "message": message} for message in notes]
    status = "completed"
    if notes and not findings:
        status = "not_checked"
    elif notes:
        status = "partial"
    return _contract.report(
        tool=TOOL,
        target=target,
        status=status,
        summary=_contract.summary_line(
            target,
            findings,
            results_note="nuclei %s over %d target(s), %s template(s) loaded, %d match(es)"
                         % (_version_label(result.get("version")),
                            len(result.get("targets") or []),
                            result.get("templates_loaded")
                            if result.get("templates_loaded") is not None else "unknown",
                            result.get("count", 0)),
            diagnostics=diagnostics,
        ),
        findings=findings,
        results=results,
        diagnostics=diagnostics,
        error="; ".join(notes) if notes else None,
    )


# --------------------------------------------------------------------------
# The command line
# --------------------------------------------------------------------------
def _inside(path, root):
    """Whether a path stays inside the directory the tool is allowed to read."""
    try:
        resolved = os.path.realpath(path)
        root_real = os.path.realpath(root)
        return os.path.commonpath([resolved, root_real]) == root_real
    except (OSError, ValueError):
        return False


def _bounded(value, low, high, name):
    if value < low or value > high:
        raise argparse.ArgumentTypeError(
            "%s must be between %d and %d" % (name, low, high))
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        description="Run nuclei templates against a host and report what matched.")
    parser.add_argument("targets", nargs="+", metavar="TARGET",
                        help="a host, an address, or an http(s) URL")
    parser.add_argument("--severity", action="append",
                        help="only these levels, comma-separated or repeated")
    parser.add_argument("--tags", action="append",
                        help="only templates carrying these tags")
    parser.add_argument("--rate-limit", type=int, default=DEFAULT_RATE_LIMIT,
                        help="requests per second nuclei may send (default %d, max %d)"
                             % (DEFAULT_RATE_LIMIT, MAX_RATE_LIMIT))
    parser.add_argument("--timeout", type=int, default=NUCLEI_TIMEOUT,
                        help="wall clock for the whole run (default %ds, max %ds)"
                             % (NUCLEI_TIMEOUT, MAX_TIMEOUT))
    parser.add_argument("--timeout-per-request", type=int,
                        default=DEFAULT_TIMEOUT_PER_REQUEST,
                        help="seconds nuclei waits per request (default %d, max %d)"
                             % (DEFAULT_TIMEOUT_PER_REQUEST, MAX_TIMEOUT_PER_REQUEST))
    parser.add_argument("--templates", default=None,
                        help="a template file or directory inside the tool sandbox; "
                             "nuclei's default directory is used when this is absent")
    parser.add_argument("--json", action="store_true",
                        help="accepted for symmetry: the report is always JSON")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        _bounded(args.rate_limit, 1, MAX_RATE_LIMIT, "--rate-limit")
        _bounded(args.timeout, 1, MAX_TIMEOUT, "--timeout")
        _bounded(args.timeout_per_request, 1, MAX_TIMEOUT_PER_REQUEST,
                 "--timeout-per-request")
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    templates = args.templates
    if templates:
        if not _inside(templates, os.getcwd()):
            _contract.emit(_contract.not_checked(
                tool=TOOL, target=args.targets[0],
                reason="the templates path must stay inside the tool sandbox directory",
                check="templates path",
            ))
        if not os.path.exists(templates):
            _contract.emit(_contract.not_checked(
                tool=TOOL, target=args.targets[0],
                reason="no template set at %s" % templates,
                check="templates path",
            ))
    targets = _normalize_targets(args.targets)
    # Ask each host whether it answers before spending a template set on it. A
    # host that refuses every connection produces no match and no error, which is
    # the one result this tool must never hand back as "clean".
    probes = [probe_target(target, timeout=min(PROBE_TIMEOUT, args.timeout_per_request))
              for target in targets]
    if targets and not any(probe["answered"] for probe in probes):
        result = {
            "available": nuclei_available(), "version": None, "findings": [],
            "count": 0, "severity_counts": {}, "targets": targets, "errors": [],
            "elapsed": 0.0, "cancelled": False, "timed_out": False, "exit_code": None,
            "templates": templates, "templates_loaded": None, "targets_loaded": None,
            "completed": False, "stats": None, "stderr_tail": "",
            "bounded": {"timeout_seconds": args.timeout,
                        "timeout_per_request_seconds": args.timeout_per_request,
                        "rate_limit_per_second": args.rate_limit,
                        "max_targets": MAX_TARGETS},
        }
        reason = ("no target answered a plain request (%s), so no template was run"
                  % (probes[0].get("reason") if probes else "no target given"))
        payload = _contract.not_checked(tool=TOOL, target=targets[0], reason=reason,
                                        check="target liveness",
                                        results=_results_block(result, probes))
        _contract.emit(payload)
    severity = None
    if args.severity:
        severity = ",".join(args.severity)
    tags = ",".join(args.tags) if args.tags else None
    result = run_nuclei(
        args.targets,
        severity=severity,
        tags=tags,
        rate_limit=args.rate_limit,
        timeout=args.timeout,
        timeout_per_request=args.timeout_per_request,
        templates=templates,
    )
    _contract.emit(_report_for(result, args.targets, probes))


if __name__ == "__main__":
    main()

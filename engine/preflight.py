# -*- coding: utf-8 -*-
"""The checks a push runs before it spends anything, one per lesson that cost a run.

`docs/CI-LESSONS.md` holds the cases and the evidence; this module is the code half
of each one. A check returns a record with a `state` rather than a boolean, because
"the check passed" and "the check could not establish the fact" are different answers
and only one of them is a pass:

    ok        the input is what the rule requires
    refused   the input breaks the rule; `detail` says how, in words a person can act
              on, and `evidence` carries what was read
    unknown   the fact could not be established here - no token, no device, no
              deployment value. Never a pass: a caller that reads unknown as ok is
              the failure these checks exist to prevent.

Nothing here sends a request. The two checks that need the network take a `fetch`
callable, so a test drives them without one and `scripts/preflight.py` supplies the
real thing.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

OK = "ok"
REFUSED = "refused"
UNKNOWN = "unknown"

Fetch = Callable[[str, Dict[str, str]], Tuple[int, Dict[str, str], bytes]]

# The action whose `script:` input is executed one line at a time through `sh -c`.
# A block written inline therefore arrives as fragments, and a loop dies with
# "syntax error: end of file unexpected".
EMULATOR_ACTION = "android-emulator-runner"

SCRIPT_KEY = re.compile(r"^\s*(?:-\s+)?script:\s*(.*)$")
LIST_ITEM = re.compile(r"^\s*-\s+\S")

# GitHub keeps one pending run per concurrency group: a newly queued run cancels
# the one already waiting, whether or not cancel-in-progress is set. These are the
# states a run can be in while it still holds that slot.
PENDING_STATUSES = ("queued", "in_progress", "waiting", "requested", "pending")


# --------------------------------------------------------------------------
# 1. A workflow `script:` input is one line
# --------------------------------------------------------------------------
def _blocks(lines: Sequence[str]) -> List[List[Tuple[int, str]]]:
    """Split a workflow into step-sized blocks at each `- ` list item."""
    blocks: List[List[Tuple[int, str]]] = []
    current: List[Tuple[int, str]] = []
    for number, line in enumerate(lines, start=1):
        if LIST_ITEM.match(line) and current:
            blocks.append(current)
            current = [(number, line)]
        else:
            current.append((number, line))
    if current:
        blocks.append(current)
    return blocks


def scan_workflow_text(text: str, name: str = "<workflow>") -> List[Dict[str, Any]]:
    """Every multi-line `script:` handed to the emulator action, with its lines.

    A block scalar is multi-line when it holds two or more non-blank lines: one
    line is the same command the action already runs, two lines are two commands
    where the author wrote one.
    """
    findings: List[Dict[str, Any]] = []
    for block in _blocks(text.splitlines()):
        if EMULATOR_ACTION not in "\n".join(line for _number, line in block):
            continue
        for position, (number, line) in enumerate(block):
            match = SCRIPT_KEY.match(line)
            if not match:
                continue
            key_indent = line.index("script:")
            rest = match.group(1).strip()
            body: List[str] = []
            if not rest or rest[0] in ("|", ">"):
                for _next_number, following in block[position + 1:]:
                    if not following.strip():
                        continue
                    if len(following) - len(following.lstrip()) <= key_indent:
                        break
                    body.append(following.strip())
            escaped = rest.startswith('"') and "\\n" in rest
            if len(body) >= 2 or escaped:
                findings.append({
                    "kind": "multiline_script",
                    "workflow": name,
                    "line": number,
                    "lines": len(body),
                    "detail": (
                        "the emulator action runs its `script:` one line at a time "
                        "through `sh -c`, so these %d lines arrive as %d separate "
                        "commands and a loop or a `{ ... }` block dies with "
                        "\"syntax error: end of file unexpected\". Put the body in a "
                        "file under scripts/ and call it with one line: "
                        "`script: bash scripts/<name>.sh`" % (len(body), len(body))
                    ) if body else (
                        "the quoted `script:` value carries escaped newlines, which "
                        "the emulator action splits into separate commands"
                    ),
                })
    return findings


def workflow_scripts(paths: Iterable[str]) -> Dict[str, Any]:
    """The check over a set of workflow files: no multi-line emulator script."""
    findings: List[Dict[str, Any]] = []
    read: List[str] = []
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except OSError as exc:
            return {
                "check": "workflow_scripts",
                "state": UNKNOWN,
                "detail": "a workflow file could not be read, so the check did not run: %s" % exc,
                "findings": findings,
            }
        read.append(path)
        findings.extend(scan_workflow_text(text, name=path))
    if not read:
        return {
            "check": "workflow_scripts",
            "state": UNKNOWN,
            "detail": "no workflow file was named, so nothing was checked",
            "findings": [],
        }
    if findings:
        return {
            "check": "workflow_scripts",
            "state": REFUSED,
            "detail": "%d workflow script input(s) carry more than one line" % len(findings),
            "findings": findings,
        }
    return {
        "check": "workflow_scripts",
        "state": OK,
        "detail": "every emulator `script:` input is one line, so the action runs it as written",
        "findings": [],
    }


# --------------------------------------------------------------------------
# 2. No run for this ref is still queued or in progress
# --------------------------------------------------------------------------
def push_series(runs: Optional[Sequence[Dict[str, Any]]]) -> Dict[str, Any]:
    """Refuse a push while a run for the same ref still holds the queue slot.

    The concurrency group keeps one running run and one pending run. A newer push
    into the same group cancels the pending one, so the middle of a burst never
    reaches a verdict and a green result keeps sliding to a later commit. The fix
    that does not change how runs are grouped is to not push into a busy series.
    """
    if runs is None:
        return {
            "check": "push_series",
            "state": UNKNOWN,
            "detail": "the runs for this ref could not be read, so it is not known "
                      "whether a push now would discard one",
            "pending": [],
        }
    pending = [run for run in runs
               if str(run.get("status") or "").lower() in PENDING_STATUSES]
    if pending:
        names = "; ".join(
            "%s (%s, %s)" % (run.get("html_url") or run.get("id") or "<no url>",
                             run.get("status"),
                             (run.get("head_sha") or "")[:12] or "<no sha>")
            for run in pending
        )
        return {
            "check": "push_series",
            "state": REFUSED,
            "detail": "a run for this ref is still queued or in progress, and a push "
                      "now joins the same concurrency group and cancels the pending "
                      "one, so that commit never reaches a verdict: %s. Wait for it, "
                      "then push." % names,
            "pending": pending,
        }
    return {
        "check": "push_series",
        "state": OK,
        "detail": "no run for this ref is queued or in progress, so a push now "
                  "starts a series of one",
        "pending": [],
    }


def fetch_runs(fetch: Fetch, repo: str, ref: str, token: str,
               limit: int = 20) -> Optional[List[Dict[str, Any]]]:
    """The newest runs for one ref, or None when they cannot be read.

    A branch name is what the API filters on; `refs/heads/main` is reduced to
    `main` here so a caller can pass either.
    """
    branch = ref.split("refs/heads/", 1)[-1]
    import json

    url = "https://api.github.com/repos/%s/actions/runs?branch=%s&per_page=%d" % (
        repo, branch, limit)
    try:
        status, _headers, body = fetch(url, {
            "Authorization": "Bearer %s" % token,
            "Accept": "application/vnd.github+json",
        })
    except Exception:  # the network, not the answer
        return None
    if status != 200:
        return None
    try:
        payload = json.loads(body.decode("utf-8") if isinstance(body, bytes) else body)
    except (ValueError, AttributeError):
        return None
    runs = payload.get("workflow_runs")
    return runs if isinstance(runs, list) else None


# --------------------------------------------------------------------------
# 3. The token carries what a workflow path needs
# --------------------------------------------------------------------------
def token_permission(fetch: Optional[Fetch], repo: str, token: Optional[str],
                     path: str = "actions/workflows") -> Dict[str, Any]:
    """Read the token's own account of itself before anything is built.

    A classic token reports its scopes on every response, and a missing `workflow`
    scope is a definite refusal. A fine-grained token reports nothing about its
    Workflows permission on any read endpoint, so this check says `unknown` for
    one rather than granting it: the permission is proven by a push that touches
    `.github/workflows/`, and pretending otherwise is how the 403 arrived after
    the work was already written.
    """
    check = "token_permission"
    if not token:
        return {
            "check": check,
            "state": UNKNOWN,
            "detail": "no token was supplied, so the token's permissions were not read. "
                      "Set GITHUB_TOKEN (or pass --token-env) and run again: a token "
                      "nobody looked at is not a token that carries the permission",
        }
    if fetch is None:
        return {
            "check": check,
            "state": UNKNOWN,
            "detail": "no transport was supplied, so the token's permissions were not read",
        }
    url = "https://api.github.com/repos/%s/%s" % (repo, path)
    try:
        status, headers, body = fetch(url, {
            "Authorization": "Bearer %s" % token,
            "Accept": "application/vnd.github+json",
        })
    except Exception as exc:  # the network, not the token
        return {
            "check": check,
            "state": UNKNOWN,
            "detail": "the token's permissions could not be read: %s" % exc,
        }
    lowered = {str(name).lower(): value for name, value in (headers or {}).items()}
    scopes = str(lowered.get("x-oauth-scopes") or "").strip()
    accepted = str(lowered.get("x-accepted-github-permissions") or "").strip()
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")

    if status == 200:
        if scopes:
            granted = [scope.strip() for scope in scopes.split(",") if scope.strip()]
            if "workflow" not in granted:
                return {
                    "check": check,
                    "state": REFUSED,
                    "detail": "the token is a classic token whose scopes do not include "
                              "`workflow` (%s), so GitHub refuses a push that touches "
                              "`.github/workflows/` with a 403 after the work is "
                              "written. Add the scope, or push the change on a branch "
                              "the token may write." % ", ".join(granted),
                    "scopes": granted,
                }
            return {
                "check": check,
                "state": OK,
                "detail": "the token is a classic token whose scopes include `workflow`, "
                          "so a push that touches `.github/workflows/` is allowed",
                "scopes": granted,
            }
        return {
            "check": check,
            "state": UNKNOWN,
            "detail": "the token reads `%s`, but a fine-grained token does not report "
                      "its Workflows permission on any read endpoint, so this check "
                      "cannot establish it. It is proven only by a push that touches "
                      "`.github/workflows/`; treat it as unproven, not granted." % path,
            "accepted": accepted,
        }
    if status == 401:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "the token was not accepted (401): it is expired or revoked",
            "status": status,
        }
    if status == 403:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "the token is refused on `%s` (403)%s. That is the answer the "
                      "push that touched a workflow file would get, so it is refused "
                      "here instead of after the work is written."
                      % (path, ("; GitHub says it needs: %s" % accepted) if accepted else ""),
            "status": status,
            "accepted": accepted,
            "body": text[:400],
        }
    if status == 404:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "the token cannot see %s (404). A fine-grained token that does "
                      "not select this repository answers 404 rather than 403, so this "
                      "is a permission answer, not a missing repository." % repo,
            "status": status,
        }
    return {
        "check": check,
        "state": UNKNOWN,
        "detail": "the workflow path answered %s, which is neither a grant nor a "
                  "refusal this check can name" % status,
        "status": status,
    }


# --------------------------------------------------------------------------
# 4. Every native ABI in a package is one the device advertises
# --------------------------------------------------------------------------
def apk_abis(entries: Iterable[str]) -> List[str]:
    """The ABIs a package carries native code for, from its own entry names."""
    abis = set()
    for name in entries:
        parts = str(name).split("/")
        if len(parts) >= 3 and parts[0] == "lib" and parts[1] and parts[2]:
            abis.add(parts[1])
    return sorted(abis)


def abi_run_path(abis: Sequence[str], abilist: str) -> Dict[str, Any]:
    """Which of the package's native ABIs this device will actually load.

    `native` is the device's own primary ABI; `translated` is an ABI the device
    advertises behind its own, which is a platform translation layer the vendor
    shipped; `cannot_run` is an ABI the device does not advertise at all, and no
    amount of app logic reaches a library that cannot be mapped. A package with
    no native code runs on any ABI.
    """
    check = "abi_run_path"
    device = [part.strip() for part in str(abilist or "").split(",") if part.strip()]
    if not device:
        return {
            "check": check,
            "state": UNKNOWN,
            "detail": "the device's abilist was not supplied, so which ABI it runs is "
                      "not known",
            "per_abi": {},
            "abis": list(abis),
        }
    if not abis:
        return {
            "check": check,
            "state": OK,
            "detail": "the package carries no native code, so every ABI can run it",
            "per_abi": {},
            "abis": [],
            "device_abilist": device,
        }
    per_abi: Dict[str, str] = {}
    for abi in abis:
        if abi == device[0]:
            per_abi[abi] = "native"
        elif abi in device:
            per_abi[abi] = "translated"
        else:
            per_abi[abi] = "cannot_run"
    runnable = [abi for abi, verdict in per_abi.items() if verdict != "cannot_run"]
    if runnable:
        translated = [abi for abi in runnable if per_abi[abi] == "translated"]
        return {
            "check": check,
            "state": OK,
            "detail": "the package's native code can load on this device: %s%s"
                      % (", ".join("%s (%s)" % (abi, per_abi[abi]) for abi in abis),
                         " through the device's own translation layer"
                         if translated else ""),
            "per_abi": per_abi,
            "abis": list(abis),
            "device_abilist": device,
        }
    return {
        "check": check,
        "state": REFUSED,
        "detail": "the package ships native code for %s only, and the device "
                  "advertises %s. Nothing in it can be mapped there: the install may "
                  "succeed and the process then dies at the first dlopen, before any "
                  "app logic runs, so a launch that fails is a fact about the ABIs and "
                  "not about the app."
                  % (", ".join(abis), ", ".join(device)),
        "per_abi": per_abi,
        "abis": list(abis),
        "device_abilist": device,
    }


def apk_abi_check(path: str, abilist: str) -> Dict[str, Any]:
    """`abi_run_path` for a package on disk, reading only its entry names."""
    import zipfile

    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.namelist()
    except (OSError, zipfile.BadZipFile) as exc:
        return {
            "check": "abi_run_path",
            "state": UNKNOWN,
            "detail": "the package could not be read as a zip, so its ABIs were not "
                      "established: %s" % exc,
            "per_abi": {},
            "abis": [],
        }
    record = abi_run_path(apk_abis(entries), abilist)
    record["package"] = path
    return record


# --------------------------------------------------------------------------
# 6. The last local run covered the suite this tree has now
# --------------------------------------------------------------------------
# The failure this answers: a local green that covered the files a change touched,
# read as a green for the tree. The number is the thing that can be compared, so the
# runner writes down how many tests it reported and what it selected, and this check
# compares that number with the number the tree collects now. An absent record is a
# refusal, not an absent answer: a green nobody wrote down cannot be checked, and
# treating silence as fine is the failure this row exists for.
SUITE = "tests"
RECORD_NAME = ".presubmit.json"


def junit_test_count(path: str) -> Optional[int]:
    """How many cases a junit report holds, or None when it cannot be read."""
    import xml.etree.ElementTree as ET

    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return None
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    if not suites:
        return None
    return sum(len(suite.findall("testcase")) for suite in suites)


# `pytest --collect-only -q` prints one line per file with the number it holds
# ("tests/test_xss_pair.py: 3"), so the tree's count is the sum of those numbers.
COLLECT_LINE = re.compile(r"^\s*\S+\.py:\s*(\d+)\s*$", re.M)


def collected_from_output(text: Optional[str]) -> Optional[int]:
    """The number of tests a `--collect-only -q` output says the tree holds."""
    counts = [int(match.group(1)) for match in COLLECT_LINE.finditer(text or "")]
    if not counts:
        return None
    total = sum(counts)
    return total or None


def suite_coverage(record: Optional[Dict[str, Any]], collected: Optional[int],
                   suite: str = SUITE) -> Dict[str, Any]:
    """Did the last recorded run cover every test this tree collects?

    `collected` is today's count, from `pytest --collect-only`. It is a separate
    measurement on purpose: a record can only ever say what it ran, and the question
    is whether that is still the suite.
    """
    check = "suite_coverage"
    if collected is None:
        return {
            "check": check,
            "state": UNKNOWN,
            "detail": "this tree's own test count could not be collected, so a recorded "
                      "run cannot be compared with it",
            "collected": None,
        }
    if not isinstance(record, dict) or not record:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "no local suite run is recorded (%s), so the green this push would "
                      "rest on was never written down and cannot be checked. Run "
                      "`python3 scripts/presubmit.py` and push after it." % RECORD_NAME,
            "collected": collected,
        }
    selection = record.get("selection")
    if isinstance(selection, str):
        selection = [selection]
    selection = [str(item).rstrip("/") for item in (selection or [])]
    if selection != [suite.rstrip("/")]:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "the recorded run selected %s rather than %s, so it was a "
                      "selection and not the suite"
                      % (", ".join(selection) or "<nothing>", suite),
            "collected": collected,
            "selection": selection,
        }
    reported = record.get("reported")
    if not isinstance(reported, int) or reported <= 0:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "the record carries no test count, so it cannot show that anything "
                      "ran. A record without a number is the silence this check refuses.",
            "collected": collected,
            "reported": reported,
        }
    if reported < collected:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "the recorded run reported %d tests and this tree collects %d: %d "
                      "of them never ran in that green. Run the suite, not a selection "
                      "of it." % (reported, collected, collected - reported),
            "collected": collected,
            "reported": reported,
        }
    if reported > collected:
        return {
            "check": check,
            "state": REFUSED,
            "detail": "the recorded run reported %d tests and this tree collects %d, so "
                      "the record is from a different tree than the one being pushed."
                      % (reported, collected),
            "collected": collected,
            "reported": reported,
        }
    return {
        "check": check,
        "state": OK,
        "detail": "the recorded run reported %d tests, the same number this tree collects, "
                  "and it selected %s" % (reported, suite),
        "collected": collected,
        "reported": reported,
    }

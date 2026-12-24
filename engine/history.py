# -*- coding: utf-8 -*-
"""Run history: every run kept, so a target can be compared with its last run.

A run is what a researcher did at one moment: the program, the target, the
tools and their versions, the findings, and when. Keeping it makes two things
possible that a log cannot: a target's own history, and a diff between
consecutive runs that says which findings are new, which are gone and which
are unchanged.

Storage is the deployment's existing state store (Redis REST in production,
a JSON document locally), under its own key, so nothing here depends on a
writable filesystem.
"""
from __future__ import annotations

import datetime
import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional

from engine import access
from engine import counts as counts_mod
from engine import redact
from engine.findings import SEVERITIES, SEVERITY_RANK, report_block, sort_findings
from engine.scope import extract_host

DOC_VERSION = 1
# Two limits, both enforced on every write. Runs are dropped oldest-first, so a
# burst of large runs can never evict the run someone is looking at now.
MAX_RUNS = 200
MAX_BYTES = 4 * 1024 * 1024


class HistoryError(RuntimeError):
    """The history could not be read or written."""


def store_from_env():
    """The deployment's store, under a history key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(
            base.url, base.token, "%s:history" % base.prefix
        )
    return access.FileStateStore(base.path + ".history.json")


def counts(findings: Iterable[Dict[str, Any]], *, population: Optional[str] = None,
           window: Optional[str] = None) -> Dict[str, Any]:
    """Findings counted with the population and window they were counted over.

    A bare total reads as a clean target when it may mean nothing ran, so the
    count carries what it counted and over what. A caller that cannot name the
    population still gets a count, and it says the population is unknown.
    """
    by_severity = {name: 0 for name in SEVERITIES}
    total = 0
    for finding in findings or []:
        total += 1
        severity = str(finding.get("severity") or "info").lower()
        by_severity[severity if severity in by_severity else "info"] += 1
    counted = counts_mod.counter(
        "findings", total,
        population=population or "findings in this run",
        window=window,
    )
    return {
        "total": total,
        "by_severity": by_severity,
        "population": counted["population"],
        "window": counted["window"],
        "completeness": counted["completeness"],
    }


def _comparison_target(target: Any) -> str:
    """The target as history compares it: a bare host, with the raw string kept.

    Two runs on one target can spell it differently - "pct-nsm.vercel.app" and
    "https://pct-nsm.vercel.app/" - and a literal comparison then reports that
    the target has no history and that nothing changed between two runs that
    were the same target. The host is what a target is compared on; the string
    the caller sent is kept beside it in target_raw so nothing is lost.
    """
    try:
        return extract_host(str(target or ""))
    except Exception:  # noqa: BLE001 - an unreadable target is compared as it came
        return str(target or "")


def owner_of(run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Who a kept run belongs to, or None for a run kept before owners existed.

    The owner is the caller's key label and the caller id the access layer
    resolves it to. A run with no owner is not public: it is a run made before
    this record carried one, and it is readable by the admin view and by nobody
    else until it is claimed.
    """
    owner = (run or {}).get("owner")
    if not isinstance(owner, dict):
        return None
    label = str(owner.get("label") or "").strip()
    caller_id = str(owner.get("id") or "").strip()
    if not label and not caller_id:
        return None
    return {"id": caller_id or None, "label": label or None}


def owner_id(owner: Optional[Dict[str, Any]]) -> Optional[str]:
    """The identity a read is filtered on: the caller id, else the label."""
    owner = owner or {}
    return str(owner.get("id") or owner.get("label") or "").strip() or None


def belongs_to(run: Optional[Dict[str, Any]], owner: Optional[Dict[str, Any]]) -> bool:
    """Whether this run is the given caller's to read.

    No owner on the caller means the admin view, which reads everything. A run
    with no owner belongs to no caller, so it is not readable by one.
    """
    wanted = owner_id(owner)
    if wanted is None:
        return True
    kept = owner_of(run)
    if kept is None:
        return False
    return owner_id(kept) == wanted or (kept.get("label") or None) == (owner or {}).get("label")


def _run_id(program: str, target: str, at: str, findings: List[Dict[str, Any]]) -> str:
    """A run's identity: what was run, where, when, and what it found.

    The four together can repeat - two runs in the same second on the same
    target that found the same things. The id stays reproducible from the run
    for anyone reading it back, and a second run that would collide gets a
    numbered suffix at append time instead of replacing the first, because a run
    silently disappearing is the one failure a run history cannot have.
    """
    seed = "|".join([
        str(program or ""), str(target or ""), str(at or ""),
        ",".join(sorted(str(item.get("fingerprint") or item.get("id") or "")
                        for item in findings)),
    ])
    return "r_" + hashlib.sha1(seed.encode("utf-8")).hexdigest()[:14]


ROUTE_FIELDS = (
    "state", "reason", "attempted", "cap", "over_cap", "delay_seconds", "attested",
    "answered", "redirected", "refused", "rejected", "not_found", "could_not_ask",
)


def route_summary(checks: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The route check as it belongs in a run record: counts, not per-path rows.

    Two runs on one target can be compared on how many routes answered, and the
    per-path detail stays in the report the run produced. The whole history is
    capped in bytes, so what is kept here is what a comparison needs.
    """
    if not checks:
        return None
    out: Dict[str, Any] = {}
    for key in ROUTE_FIELDS:
        if key in checks:
            out[key] = checks[key]
    posture = checks.get("posture")
    out["posture"] = posture.get("status") if isinstance(posture, dict) else posture
    out["confirmed"] = sum(int(checks.get(key) or 0) for key in
                           ("answered", "redirected", "refused", "rejected"))
    return out


def make_run(*, program: Optional[str], target: str, route: str,
             findings: Optional[Iterable[Dict[str, Any]]] = None,
             tools: Optional[Iterable[Dict[str, Any]]] = None,
             at: str, scope: Optional[Dict[str, Any]] = None,
             status: str = "ok",
             route_checks: Optional[Dict[str, Any]] = None,
             context: Optional[Iterable[Dict[str, Any]]] = None,
             session: Optional[Dict[str, Any]] = None,
             job_id: Optional[str] = None,
             manifest_sha256: Optional[str] = None,
             started_at: Optional[str] = None,
             finished_at: Optional[str] = None,
             duration_ms: Optional[int] = None,
             duration_unknown_reason: Optional[str] = None,
             exit_code: Optional[int] = None,
             termination: Optional[Dict[str, Any]] = None,
             environment: Optional[Dict[str, Any]] = None,
             artefact: Optional[Dict[str, Any]] = None,
             state: str = "finished",
             verdict: Optional[str] = None,
             verdict_reason: Optional[str] = None,
             ai: Optional[Dict[str, Any]] = None,
             conduct: Optional[Dict[str, Any]] = None,
             owner: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One run record, ready to append.

    A field this record cannot fill is written as null with the reason, never
    left out and never defaulted to zero: a reader has to be able to tell "not
    applicable to this kind of run" from "we did not record it".
    """
    found = sort_findings(findings or [])
    entry_run_id = _run_id(program or "", target, at, found)
    entry = {
        "run_id": entry_run_id,
        "at": at,
        "route": route,
        # Who asked. A run kept without this is readable by the admin view only,
        # so a caller cannot read another caller's target, findings or report.
        "owner": owner_of({"owner": owner}),
        "program": program or None,
        "target": _comparison_target(target),
        "target_raw": target,
        "status": status,
        "scope": dict(scope or {}),
        "tools": [_tool_entry(tool) for tool in tools or []],
        "findings": found,
        "counts": counts(found),
        # Job identity and what the run was authorised against. The run id is
        # the job id unless a caller has one of its own from the provisioning
        # side, so a tool run and an environment run are addressable the same way.
        "job_id": job_id or entry_run_id,
        # Whether the run reached a terminal state, kept apart from any verdict:
        # a run that died is a statement about our infrastructure, not about the
        # target, and it must not be read as a verdict of any kind.
        "state": state,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "manifest_sha256": manifest_sha256 or None,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_ms": int(duration_ms) if duration_ms is not None else None,
        "termination": dict(termination) if termination else {
            "exit_code": exit_code,
            "reason": None if exit_code is not None else "no_exit_code",
        },
        "environment": dict(environment) if environment else {
            "applicable": False,
            "reason": "tool_run_has_no_environment",
            "image_digest": None,
            "backend": None,
            "provider_version": None,
        },
        "artefact": dict(artefact) if artefact else {
            "applicable": False,
            "reason": "run_named_no_artefact",
            "sha256": None,
            "authenticity": None,
        },
        # What the researcher attested before the run, in their own words, so a
        # report written from this run can carry the disclosure it was written
        # under instead of a summary of it. Absent, not empty, on a run that
        # carried no attestation - and such a run is refused before it starts.
        "conduct": {name: dict(value) for name, value in (conduct or {}).items() if value} or None,
    }
    # Every count the record carries names what it counted and over what, so a
    # zero can be read as a measured silence rather than as a clean target.
    checks_run = sum(
        1 for tool in entry["tools"]
        if str(tool.get("status") or "ok") not in ("not_checked", "timeout", "error")
    )
    entry["counters"] = {
        "findings": counts_mod.counter(
            "findings", len(found), population="findings in this run", window=at),
        "tools_run": counts_mod.counter(
            "tools_run", len(entry["tools"]), population="tools invoked by this run",
            window=at),
        "checks_run": counts_mod.counter(
            "checks_run", checks_run,
            population="tool runs that produced a verdict in this run", window=at),
        "checks_not_run": counts_mod.counter(
            "checks_not_run", len(entry["tools"]) - checks_run,
            population="tool runs with no verdict in this run", window=at),
    }
    if entry["duration_ms"] is None:
        # Never zero for an unmeasured run: zero is a measurement, and saying
        # nothing took no time is a claim the record cannot support.
        entry["duration_unknown_reason"] = duration_unknown_reason or "not_measured"
    kept_context = [dict(item) for item in context or []]
    if kept_context:
        # Facts about the target that are not findings: same title, detail and
        # evidence, no severity. Kept beside the findings so the count means what
        # it says and the substance stays in the report.
        entry["context"] = kept_context
    summary = route_summary(route_checks)
    if summary is not None:
        entry["route_checks"] = summary
    # What the run says about AI assistance, kept in the record rather than in a
    # log line: on a platform that makes disclosure and attestation a condition,
    # this block is the defence and it has to outlive the process.
    if ai is not None:
        entry["ai"] = dict(ai)
    # A session is recorded by label and by the fact that the account is the
    # user's own. Its material never reaches this document.
    if session:
        entry["session"] = {
            "label": session.get("label"),
            "program": session.get("program"),
            "host": session.get("host"),
            "account_owned": bool(session.get("account_owned")),
            "used": bool(session.get("used")),
            **({"reason": session["reason"]} if session.get("reason") else {}),
        }
    return entry


def _tool_entry(tool: Dict[str, Any]) -> Dict[str, Any]:
    """One tool's contribution, with its argv redacted before it is kept.

    The argv is what shows whether a run stayed inside scope, so it is kept with
    its flags and its targets intact. A secret value on the same command line is
    removed, and an argument that cannot be redacted safely is not kept at all.
    """
    item = dict(tool)
    if "argv" in item:
        outcome = redact.redact_argv(item.get("argv"))
        item["argv"] = outcome["argv"]
        item["argv_redacted"] = outcome["redacted"]
        if outcome["reason"]:
            item["argv_not_recorded"] = outcome["reason"]
    if item.get("duration_ms") is None:
        item["duration_ms"] = None
        item.setdefault("duration_unknown_reason", "not_measured")
    return item


def _older_than(stamp: Optional[str], now: Optional[str], seconds: int) -> bool:
    """Whether a recorded instant is older than `seconds` before `now`."""
    if not stamp:
        return True
    if seconds <= 0:
        return True
    try:
        then = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")
        reference = (datetime.datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ")
                     if now else datetime.datetime.utcnow())
    except (TypeError, ValueError):
        return True
    return (reference - then).total_seconds() >= seconds


def is_clean(run: Optional[Dict[str, Any]]) -> bool:
    """A run may be read as clean only if it finished, said ok, and found nothing.

    A run that died, a run that was aborted and a run still running are all
    "not clean" - none of them is evidence that the target is clean.
    """
    if not run:
        return False
    if run.get("state") != "finished":
        return False
    if str(run.get("status") or "") != "ok":
        return False
    return int(((run.get("counts") or {}).get("total") or 0)) == 0


def _key(finding: Dict[str, Any]) -> str:
    return str(finding.get("fingerprint") or finding.get("id") or finding.get("title") or "")


def diff(previous: Optional[Dict[str, Any]], current: Dict[str, Any]) -> Dict[str, Any]:
    """New, gone and unchanged findings between two runs on the same target.

    With no previous run, every finding is new and nothing is gone: a first run
    has nothing to be compared against, and saying so is not the same as saying
    the target was clean before.
    """
    current_findings = (current or {}).get("findings") or []
    if not previous:
        return {
            "has_previous": False,
            "previous_run_id": None,
            "new": list(current_findings),
            "gone": [],
            "unchanged": [],
        }
    before = {_key(finding): finding for finding in previous.get("findings") or []}
    after = {_key(finding): finding for finding in current_findings}
    return {
        "has_previous": True,
        "previous_run_id": previous.get("run_id"),
        "new": [finding for key, finding in after.items() if key not in before],
        "gone": [finding for key, finding in before.items() if key not in after],
        "unchanged": [finding for key, finding in after.items() if key in before],
    }


def export_markdown(run: Dict[str, Any]) -> str:
    """One run as a report document, findings in submission order."""
    findings = sort_findings(run.get("findings") or [])
    scope = run.get("scope") or {}
    lines = [
        "# Run report: %s" % (run.get("target") or ""),
        "",
        "- Program: %s" % (run.get("program") or "none"),
        "- Target: %s" % (run.get("target") or ""),
        "- Run at: %s" % (run.get("at") or ""),
        "- Route: %s" % (run.get("route") or ""),
        "- Run id: %s" % (run.get("run_id") or ""),
    ]
    if scope.get("value"):
        lines.append("- Scope asset: %s (%s, %s)" % (
            scope.get("value"), scope.get("type") or "asset",
            scope.get("verification") or "unverified"))
    tools = [tool for tool in run.get("tools") or [] if tool.get("id")]
    if tools:
        lines.append("- Tools: %s" % ", ".join(
            "%s %s" % (tool.get("id"), tool.get("version") or "") for tool in tools).strip())
    summary = run.get("counts") or counts(findings)
    lines += ["- Findings: %d" % summary.get("total", len(findings))]
    routes = run.get("route_checks") or {}
    if routes.get("state") == "checked":
        lines.append(
            "- Routes: %d asked, %d confirmed (%d answered, %d redirected, %d refused), "
            "%d came back 404, %d over the cap"
            % (
                int(routes.get("attempted") or 0),
                int(routes.get("confirmed") or 0),
                int(routes.get("answered") or 0),
                int(routes.get("redirected") or 0),
                int(routes.get("refused") or 0),
                int(routes.get("not_found") or 0),
                int(routes.get("over_cap") or 0),
            )
        )
    elif routes.get("state") == "not_checked" and routes.get("reason"):
        lines.append("- Routes: none asked (%s)" % routes.get("reason"))
    lines.append("")
    kept_context = run.get("context") or []
    if kept_context:
        lines += ["## Context", "",
                  "Facts the run established about the target. They are not findings: "
                  "there is nothing to fix and nothing to submit.", ""]
        for item in kept_context:
            lines.append("### %s" % (item.get("title") or "Context"))
            if item.get("summary"):
                lines.append("")
                lines.append(str(item["summary"]).strip())
            for piece in item.get("evidence") or []:
                lines.append("")
                lines.append("- %s" % (piece.get("label") or "evidence"))
                excerpt = str(piece.get("excerpt") or "").strip()
                if excerpt:
                    lines += ["", "```", excerpt, "```"]
            lines.append("")
    if not findings:
        lines += ["No findings: the tools ran and reported nothing to submit.", ""]
        return "\n".join(lines).rstrip() + "\n"
    for finding in findings:
        lines.append(report_block(finding).rstrip())
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def document_size(doc: Dict[str, Any]) -> int:
    """The serialized size of the whole history document, in bytes."""
    return len(json.dumps(doc, ensure_ascii=False, sort_keys=False).encode("utf-8"))


def policy_ref(text: Any, source: Optional[str], read_at: Optional[str]) -> Optional[Dict[str, Any]]:
    """What a run keeps about the policy it stood on: a hash, a source, a date.

    The text itself is kept once in the history document, keyed by its hash, so
    two hundred runs against one program do not carry two hundred copies of a
    policy that never changed. A run still says which policy it stood on, and a
    later reader can recover the text as it was read that day.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    return {
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "source": str(source or "unknown"),
        "read_at": str(read_at or ""),
    }


def _prune_policies(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only the policy texts a kept run still points at."""
    kept = doc.get("policies")
    if not isinstance(kept, dict):
        return {}
    wanted = set()
    for run in doc.get("runs") or []:
        ref = run.get("policy")
        if isinstance(ref, dict) and ref.get("sha256"):
            wanted.add(str(ref["sha256"]))
    return {key: value for key, value in kept.items() if key in wanted}


def _prune(doc: Dict[str, Any]) -> int:
    """Drop the oldest runs until the document fits both limits.

    The newest run is always kept: a history that cannot hold the run that was
    just made is not a history. Returns how many runs were dropped.
    """
    runs = doc.get("runs") or []
    dropped = 0
    while len(runs) > MAX_RUNS:
        runs.pop(0)
        dropped += 1
    while len(runs) > 1 and document_size(dict(doc, runs=runs)) > MAX_BYTES:
        runs.pop(0)
        dropped += 1
    doc["runs"] = runs
    return dropped


class History:
    """The run history document, read and written through a state store."""

    def __init__(self, store=None):
        self.store = store if store is not None else store_from_env()
        self.last_pruned = 0

    def _load(self) -> Dict[str, Any]:
        try:
            doc = self.store.load_doc()
        except access.StateUnavailable as exc:
            raise HistoryError("the run history could not be read: %s" % exc)
        if not isinstance(doc, dict):
            return {"version": DOC_VERSION, "runs": []}
        doc.setdefault("version", DOC_VERSION)
        runs = doc.get("runs")
        doc["runs"] = [run for run in runs if isinstance(run, dict)] if isinstance(runs, list) else []
        return doc

    def _save(self, doc: Dict[str, Any]) -> None:
        try:
            self.store.save_doc(doc)
        except access.StateUnavailable as exc:
            raise HistoryError("the run history could not be written: %s" % exc)

    def start(self, **kwargs: Any) -> Dict[str, Any]:
        """Keep a run before it finishes, so a crash leaves a record to reconcile.

        A run that started and never wrote anything is invisible, and a run that
        stays "running" for ever reads as work in progress when the process is
        long gone. This writes the entry at the start with `state: running`.
        """
        entry = make_run(state="running", **kwargs)
        return self.append(entry)

    def finish(self, run_id: str, **updates: Any) -> Optional[Dict[str, Any]]:
        """Move a started run to its terminal state, keeping its place."""
        doc = self._load()
        for index, row in enumerate(doc["runs"]):
            if str(row.get("run_id") or "") != str(run_id):
                continue
            finished = dict(row)
            finished.update(updates)
            finished["state"] = "finished"
            doc["runs"][index] = finished
            self._save(doc)
            return finished
        return None

    def reconcile(self, *, now: Optional[str] = None,
                  stale_seconds: int = 0) -> List[Dict[str, Any]]:
        """Close runs whose process is gone, as `run_died`, at startup.

        `run_died` is a statement about our own infrastructure, not a verdict
        about the target, so a reconciled run carries no verdict and is never
        read as clean.
        """
        doc = self._load()
        closed: List[Dict[str, Any]] = []
        changed = False
        for index, row in enumerate(doc["runs"]):
            if row.get("state") != "running":
                continue
            if stale_seconds and not _older_than(row.get("started_at") or row.get("at"),
                                                now, stale_seconds):
                continue
            ended = dict(row)
            ended["state"] = "run_died"
            ended["verdict"] = None
            ended["verdict_reason"] = "run_died_before_verdict"
            ended["termination"] = {"exit_code": None, "reason": "process_gone"}
            ended["reconciled_at"] = now
            doc["runs"][index] = ended
            closed.append(ended)
            changed = True
        if changed:
            self._save(doc)
        return closed

    def append(self, entry: Dict[str, Any],
               policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Keep one run, then prune: newest MAX_RUNS, whole document under MAX_BYTES.

        `policy` is the policy text the run was authorised against, with where
        it was read and when. Its text is stored once in the document and the
        run keeps the hash, the source and the date.
        """
        doc = self._load()
        ref = policy_ref((policy or {}).get("text"), (policy or {}).get("source"),
                         (policy or {}).get("read_at") or entry.get("at"))
        if ref:
            entry = dict(entry, policy=ref)
            doc.setdefault("policies", {})[ref["sha256"]] = {
                "text": policy["text"],
                "source": ref["source"],
                "read_at": ref["read_at"],
            }
        taken = {str(row.get("run_id") or "") for row in doc["runs"]}
        if entry.get("run_id") in taken:
            base = str(entry["run_id"])
            index = 2
            while "%s-%d" % (base, index) in taken:
                index += 1
            entry = dict(entry, run_id="%s-%d" % (base, index))
        doc["runs"].append(entry)
        dropped = _prune(doc)
        if dropped:
            doc["pruned_runs"] = int(doc.get("pruned_runs") or 0) + dropped
        doc["policies"] = _prune_policies(doc)
        self.last_pruned = dropped
        self._save(doc)
        return entry

    def record(self, policy: Optional[Dict[str, Any]] = None,
               skip_if_empty: bool = False, **kwargs: Any) -> Optional[Dict[str, Any]]:
        """Keep a run, unless it holds nothing a later reader could compare.

        A run with no findings and no target has nothing to say about any
        target, so it is not kept; it is counted instead, so the storage report
        shows what was left out rather than dropping it silently.
        """
        entry = make_run(**kwargs)
        if skip_if_empty and not entry["findings"] and not entry["target"]:
            doc = self._load()
            doc["skipped_runs"] = int(doc.get("skipped_runs") or 0) + 1
            self._save(doc)
            return None
        return self.append(entry, policy=policy)

    def policy_for(self, run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """The policy a run stood on, as it was read that day, if still held."""
        ref = (run or {}).get("policy")
        if isinstance(ref, str):
            return {"text": ref, "source": None, "read_at": None}
        if not isinstance(ref, dict):
            return None
        sha = str(ref.get("sha256") or "")
        stored = (self._load().get("policies") or {}).get(sha) if sha else None
        if not isinstance(stored, dict):
            return None
        return {
            "text": stored.get("text"),
            "source": stored.get("source") or ref.get("source"),
            # The run's own reference wins. The stored entry is shared by every run
            # that read the same text, and `append` rewrites it with the newest
            # read, so taking the stored date answers "when was this text last
            # read" when the caller asked "when did this run read it". A second run
            # on the same policy then moved the first run's timestamp, which is how
            # a validation came back a second later than the run it validated.
            "read_at": ref.get("read_at") or stored.get("read_at"),
        }

    def replace(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Put a run back under its own id, keeping its place in the history.

        An entry that carries no id is a new entry, not a replacement: matching it
        against a stored run that also has none would overwrite an unrelated run in
        place, and a run record that silently eats another is worse than a
        duplicate. So it gets an id of its own and is appended.
        """
        wanted = str((entry or {}).get("run_id") or "").strip()
        if not wanted:
            entry = dict(entry or {}, run_id=_run_id(
                str((entry or {}).get("program") or ""),
                str((entry or {}).get("target") or ""),
                str((entry or {}).get("at") or ""),
                list((entry or {}).get("findings") or []),
            ))
            return self.append(entry)
        doc = self._load()
        for index, row in enumerate(doc["runs"]):
            if str(row.get("run_id") or "").strip() == wanted:
                doc["runs"][index] = entry
                self._save(doc)
                return entry
        return self.append(entry)

    def runs(self, program: Optional[str] = None, target: Optional[str] = None,
             limit: int = 20,
             owner: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Newest first, optionally narrowed to one program, target and owner.

        `owner` is the caller asking. Omitted means the admin view, which reads
        every run; given means only that caller's runs, and never the runs kept
        before owners were recorded.
        """
        rows = self._load()["runs"]
        if owner is not None:
            rows = [row for row in rows if belongs_to(row, owner)]
        if program is not None:
            rows = [row for row in rows if (row.get("program") or None) == (program or None)]
        if target is not None:
            wanted = _comparison_target(target)
            rows = [row for row in rows
                    if _comparison_target(row.get("target_raw") or row.get("target")) == wanted]
        rows = list(reversed(rows))
        return rows[:max(1, int(limit))]

    def activity_by_owner(self) -> Dict[str, Dict[str, Any]]:
        """What each owner did, read out of the runs already kept.

        No new storage: a run has carried its owner since the owner was added to
        the record, so the count, the programs and the last activity are a read
        of that same document. Keyed by caller id and by label, because a run's
        owner carries both and the caller list may match on either.

        A run with no owner is not counted against anybody: it is a run kept
        before owners existed, and handing it to a caller is the admin's
        `claim_unowned`, not this read.
        """
        counts: Dict[str, Dict[str, Any]] = {}
        for row in self._load().get("runs") or []:
            owner = owner_of(row)
            if owner is None:
                continue
            program = str(row.get("program") or "").strip() or "(no program named)"
            at = str(row.get("at") or "").strip()
            for key in (owner.get("id"), owner.get("label")):
                if not key:
                    continue
                entry = counts.setdefault(key, {"runs": 0, "programs": {}, "last_at": None})
                entry["runs"] += 1
                entry["programs"][program] = entry["programs"].get(program, 0) + 1
                if at and (entry["last_at"] is None or at > entry["last_at"]):
                    entry["last_at"] = at
        summary: Dict[str, Dict[str, Any]] = {}
        for key, entry in counts.items():
            summary[key] = {
                "runs": entry["runs"],
                "last_at": entry["last_at"],
                # Most-run first: the program a caller lives in is the first thing
                # the owner should read, and a tie falls back to the name so two
                # reads of the same record give the same order.
                "programs": [
                    {"program": program, "runs": runs}
                    for program, runs in sorted(entry["programs"].items(),
                                                key=lambda pair: (-pair[1], pair[0]))
                ],
            }
        return summary

    def run(self, run_id: str,
            owner: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """One run by id, and None when it is not this caller's to read.

        None rather than a refusal, because the route answers 404: whether
        another caller's run exists is itself that caller's information.
        """
        for row in reversed(self._load()["runs"]):
            if row.get("run_id") == run_id:
                if owner is not None and not belongs_to(row, owner):
                    return None
                return row
        return None

    def claim_unowned(self, owner: Dict[str, Any]) -> Dict[str, Any]:
        """Give every run kept before owners existed to one caller.

        A run made before this record carried an owner belongs to no one, and
        the alternative to claiming it is losing the owner's own history to a
        change he did not ask for. The admin view does this once, by label, and
        it says how many runs it moved.
        """
        cleaned = owner_of({"owner": owner})
        if cleaned is None or not cleaned.get("label"):
            raise HistoryError("a claim needs a caller label")
        doc = self._load()
        moved = 0
        for index, row in enumerate(doc["runs"]):
            if owner_of(row) is not None:
                continue
            doc["runs"][index] = dict(row, owner=cleaned)
            moved += 1
        if moved:
            self._save(doc)
        return {
            "owner": cleaned,
            "runs_claimed": moved,
            # Running it twice is safe and says so: the second call finds
            # nothing unowned and reports zero rather than claiming the same
            # runs again or failing.
            "sentence": ("Moved %d run%s to %s."
                         % (moved, "" if moved == 1 else "s", cleaned.get("label"))
                         if moved else
                         "Nothing to move: every kept run already has an owner."),
        }

    def latest_with_diff(self, program: Optional[str], target: str,
                         owner: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """The target's last two runs, and what changed between them."""
        rows = self.runs(program=program, target=target, limit=2, owner=owner)
        if not rows:
            return {"target": target, "program": program, "run": None,
                    "previous": None, "diff": diff(None, {"findings": []})}
        current = rows[0]
        previous = rows[1] if len(rows) > 1 else None
        return {"target": target, "program": program, "run": current,
                "previous": previous, "diff": diff(previous, current)}

    def storage(self) -> Dict[str, Any]:
        """What the history is using, and what has been dropped to stay inside."""
        doc = self._load()
        return {
            "runs_kept": len(doc["runs"]),
            "policies_kept": len(doc.get("policies") or {}),
            "skipped_runs": int(doc.get("skipped_runs") or 0),
            "max_runs": MAX_RUNS,
            "bytes": document_size(doc),
            "max_bytes": MAX_BYTES,
            "pruned_runs": int(doc.get("pruned_runs") or 0),
        }

    def targets(self, program: Optional[str] = None,
                owner: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Every target with history, newest activity first.

        A target is a list of runs, so it is filtered the same way they are: a
        caller sees the targets it ran against and no others.
        """
        seen: Dict[tuple, Dict[str, Any]] = {}
        for row in self._load()["runs"]:
            if owner is not None and not belongs_to(row, owner):
                continue
            if program is not None and (row.get("program") or None) != (program or None):
                continue
            key = (row.get("program"), row.get("target"))
            entry = seen.setdefault(key, {
                "program": row.get("program"), "target": row.get("target"),
                "run_count": 0, "last_run_at": "", "last_run_id": "",
                "last_counts": {}, "owner": (owner_of(row) or {}).get("label"),
            })
            entry["run_count"] += 1
            if str(row.get("at") or "") >= str(entry["last_run_at"] or ""):
                entry["last_run_at"] = row.get("at") or ""
                entry["last_run_id"] = row.get("run_id") or ""
                entry["last_counts"] = row.get("counts") or {}
        return sorted(seen.values(), key=lambda item: str(item["last_run_at"]), reverse=True)

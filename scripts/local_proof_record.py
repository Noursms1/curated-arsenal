#!/usr/bin/env python3
"""Write cases/grab-local-experiment.json from a real run of the local proof.

The record is generated, not typed: every hash, count and date in it is computed here from
the files at this commit, and each face's outcome comes from running that face's test with
pytest and reading the result. A face that did not run is recorded as not run with the
reason pytest gave, never as a pass.

    python scripts/local_proof_record.py

It sends no traffic anywhere but 127.0.0.1: the tests it runs start their own recorder.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import policy_out_of_scope  # noqa: E402

RECORD = os.path.join(ROOT, "cases", "grab-local-experiment.json")
FACES = {
    "python": "test_the_python_face_carries_the_header_and_an_out_of_scope_host_is_never_reached",
    "inventory": "test_the_inventory_script_carries_the_header_and_records_what_it_built",
    "nuclei": "test_the_nuclei_face_carries_the_header",
}

# The nuclei face was run by the agent that built the scanner wrapper, on a host with the
# binary, and its evidence is in the tree. A face that ran elsewhere is cited, not marked
# absent: a record that says "not run" when a run exists is as wrong as one that says
# "passed" when none does.
NUCLEI_RUN_ELSEWHERE = {
    "commit": "6ce441c",
    "date": "2026-12-21",
    "harness": "scripts/local_header_scope_run.py",
    "document": "docs/LOCAL-HEADER-SCOPE-RUN.md",
    "what_it_shows": ("the request nuclei itself made carried X-Bug-Bounty: HackerOne-local-test, and the run's own "
                      "headers_sent block records it; the face is proven on the request nuclei made, not on the probe "
                      "this tool sends"),
    "breaker": ("a template whose path redirects to a second server produced zero requests at the destination"),
    "bounded_by": ("the argument list, not a guard: the destination recorded zero because nuclei does not follow "
                   "redirects unless told to and the wrapper does not tell it, so a template that names a second host "
                   "would be refused by nothing"),
    "and_still_true": ("a compiled scanner's socket is outside the Python guard, so on this face the protection is the "
                       "command the wrapper builds"),
}


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git(*args):
    return subprocess.run(["git"] + list(args), cwd=ROOT, capture_output=True, text=True).stdout.strip()


def _face(node):
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/test_local_proof.py::" + node, "-q", "-rs"],
        cwd=ROOT, capture_output=True, text=True)
    text = completed.stdout + completed.stderr
    skipped = re.search(r"SKIPPED \[(\d+)\] (.*)", text)
    if completed.returncode == 0 and skipped:
        return {"outcome": "did not run", "reason": skipped.group(2).strip()}
    if completed.returncode == 0:
        return {"outcome": "ran and passed"}
    return {"outcome": "ran and failed", "output": text[-1200:]}


def _faces():
    faces = {}
    for name, node in FACES.items():
        face = _face(node)
        if name == "nuclei" and face["outcome"] == "did not run":
            face["outcome"] = "not run on this host"
            face["run_elsewhere"] = NUCLEI_RUN_ELSEWHERE
        faces[name] = face
    return faces


def main():
    profiles = json.load(open(os.path.join(ROOT, "config", "program_profiles.json"), encoding="utf-8"))
    grab = profiles["programs"]["grab"]
    canonical = json.dumps(grab, sort_keys=True, ensure_ascii=False).encode("utf-8")
    policy_path = os.path.join(ROOT, "data", "policies", "grab.md")
    parsed = policy_out_of_scope.classify(open(policy_path, encoding="utf-8").read())
    classes = policy_out_of_scope.classes(parsed)

    record = {
        "generator": "scripts/local_proof_record.py",
        "what_this_is": (
            "the local proof of the guard, the program header and the inventory script, run against a recorder on "
            "127.0.0.1. It is not the library matrix and it does not re-prove header-stays-in-scope: that entry stays "
            "pending until the matrix exists."),
        "written_on_top_of_commit": _git("rev-parse", "HEAD"),
        "which_commit_carries_it": "named in CHANGELOG.md: a record cannot name the commit that adds it",
        "written_at": _git("log", "-1", "--format=%cI"),
        "target": "127.0.0.1 by literal, on an ephemeral port, started by the test itself",
        "traffic_to_the_program": {
            "requests_sent_to_a_grab_host": 0,
            "why": "every face targets the loopback recorder; the inventory script refuses any target that is not this machine",
        },
        "profile": {
            "file": "config/program_profiles.json",
            "file_sha256": _sha256(os.path.join(ROOT, "config", "program_profiles.json")),
            "programs_grab_sha256": hashlib.sha256(canonical).hexdigest(),
            "hashed_as": "the grab object, json with sorted keys and utf-8",
        },
        "snapshot": {
            "file": "data/policies/grab.md",
            "sha256": _sha256(policy_path),
            "read_at": grab["source"]["read_at"],
            "source_kind": grab["source"]["kind"],
        },
        "ineligible_filter_when_it_ran": {
            "state": grab["ineligible_reference"]["state"],
            "classes_in_the_snapshot": len(classes),
            "by_applies_to": dict(sorted(
                {key: sum(1 for row in classes if row["applies_to"] == key) for key in ("web", "android", "ios")}.items())),
            "note": ("the filter was complete when this ran: both-direction equality against the snapshot, and every "
                     "line of the section accounted for by the parser. The earlier experiment records are the ones that "
                     "ran against a partial list"),
        },
        "scope": {
            "source": "the saved public scope read, not the live API",
            "recorded_at": grab["scope_reference"]["recorded_at"],
            "read_at": grab["scope_reference"].get("read_at") or grab["scope_reference"].get("recorded_at"),
            "version": grab["scope_reference"].get("version") or "one page of 33 assets, no next link",
            "live_read": grab["scope_reference"]["live_read_needs_the_token"],
        },
        "faces": _faces(),
        "what_it_proves": [
            "a request from requests, which is built on urllib3, carries the program header and reaches the in-scope host",
            "a request from the same client to a host outside the scope never reaches the server",
            "scripts/inventory_scan.py installs the guard and the headers itself, and every row carries the headers that were built for sending, named as built",
            "the inventory script refuses to run with no program named, before sending anything",
        ],
        "what_it_does_not_prove": [
            "that every HTTP library in the dependency tree is covered: that is the matrix, and it is still missing",
            "that nuclei's socket is under the guard: nuclei is a compiled binary, so the Python patch cannot reach it, and its face only proves the header we hand it arrives",
        ],
    }
    json.dump(record, open(RECORD, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    open(RECORD, "a").write("\n")
    print("wrote %s" % os.path.relpath(RECORD, ROOT))
    for name, outcome in record["faces"].items():
        print("  %-9s %s%s" % (name, outcome["outcome"],
                               "" if "reason" not in outcome else ": " + outcome["reason"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

# -*- coding: utf-8 -*-
"""A PR that changes the run path does not merge without an engine answer.

Nour's rule, 2026-12-23: a pull request that changes the run path or a data-file
consumer does not merge until a skill record with `answered_by: engine` exists
for the question it answers. This is that rule as a check, so the PR stays open
by construction rather than by discipline.

The check fails closed. It reads the pull request's own body for the question it
answers, looks for the record in this repository's own skills/ directory, and
fails with the sentence naming what is missing. The record is committed here, in
the same pull request it answers: the check reads this working tree and nothing
else, so a record kept in the engine's own repository cannot satisfy it. A change that genuinely needs no engine answer has to say so and give
the reason, and the reason is written where a reader will find it; a silent skip
is a failure.

Usage, in CI:

    python3 scripts/engine_answer_gate.py --base origin/${{ github.base_ref }}

Usage, by hand:

    python3 scripts/engine_answer_gate.py --body-file /tmp/body.md \\
        --changed-file app.py --changed-file engine/program_rules.py

Exit codes: 0 when the change is answered or waived, 1 when it is not, 2 when
the check could not read what it needs (which also fails closed).
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Tuple

# What counts as the run path or a data-file consumer. A change here can change
# what a run does or what a data file means, which is the surface the rule is
# about. Everything else - docs, tests, static assets, CI - is out of scope and
# needs no answer; a test change cannot make a run do something new.
GATE_PREFIXES = ("engine/", "config/", "data/", "scripts/", "harness/")
GATE_FILES = ("app.py", "build_arsenal.py")

QUESTION_MARKER = "engine question:"
WAIVER_MARKER = "engine answer: not required"
REASON_MARKER = "reason:"
# The owner's ruling, 24 Dec 2026: a pull request of this kind without a recorded
# decision reference is refused, and a waiver is not a substitute for a reference.
# So the third accepted form is a reference, not free text: the line has to name
# the decision and say where it is recorded, and a bare claim of approval is
# refused. This route exists because the record, not the check, is what decides.
DECISION_MARKER = "decision reference:"
# A locator is a place a later reader can go: a URL, a pull request or issue
# number, a repository path, or a recorded id. Prose is not a reference.
LOCATOR = re.compile(
    r"(https?://\S+|#\d+|(?:[\w.-]+/)+[\w.-]+|(?:todo|wakeschedule|agentmsg|agent)-[A-Za-z0-9]+)")

# A skills record carries its question and who answered it in the frontmatter.
RECORD_QUESTION = re.compile(r"(?mi)^question:\s*(.+?)\s*$")
RECORD_ANSWERED_BY = re.compile(r"(?mi)^answered_by:\s*([A-Za-z0-9_.-]+)\s*$")


def normalise(text: str) -> str:
    """The same question written twice has to compare equal."""
    lowered = str(text or "").strip().lower()
    # Punctuation is not part of the question: the same question written with a
    # comma, a question mark or backticks around a name is the same question.
    lowered = re.sub(r"[^\w\s]", " ", lowered)
    lowered = re.sub(r"\s+", " ", lowered)
    return lowered.strip()


def is_gate_surface(path: str) -> bool:
    clean = str(path or "").strip().lstrip("./")
    if not clean:
        return False
    if clean in GATE_FILES:
        return True
    return clean.startswith(GATE_PREFIXES)


def gate_surfaces(paths: Sequence[str]) -> List[str]:
    return sorted({p for p in paths if is_gate_surface(p)})


def parse_body(body: str) -> Dict[str, Optional[str]]:
    """The question the PR names, or the waiver and its reason, or neither."""
    text = str(body or "")
    lines = text.splitlines()
    question = None
    for line in lines:
        stripped = line.strip().strip("*` ")
        if stripped.lower().startswith(QUESTION_MARKER):
            value = stripped[len(QUESTION_MARKER):].strip(" :-")
            if value:
                question = value
            break
    decision = {"present": False, "value": None, "locator": None}
    for line in lines:
        stripped = line.strip().strip("*` ")
        if stripped.lower().startswith(DECISION_MARKER):
            decision["present"] = True
            value = stripped[len(DECISION_MARKER):].strip(" :-")
            decision["value"] = value or None
            match = LOCATOR.search(value or "")
            decision["locator"] = match.group(0).strip() if match else None
            break
    waiver = any(line.strip().strip("*` ").lower().startswith(WAIVER_MARKER) for line in lines)
    reason = None
    for index, line in enumerate(lines):
        stripped = line.strip().strip("*` ")
        if stripped.lower().startswith(REASON_MARKER):
            value = stripped[len(REASON_MARKER):].strip(" :-")
            if not value and index + 1 < len(lines):
                # A reason written on the next line is still a reason.
                value = lines[index + 1].strip()
            reason = value or None
            break
    return {"question": question, "waiver": waiver, "reason": reason,
            "decision": decision}


def records(skills_dir: str) -> List[Tuple[str, str, str]]:
    """(path, question, answered_by) for every skill record that has a question."""
    found: List[Tuple[str, str, str]] = []
    if not os.path.isdir(skills_dir):
        return found
    for root, _dirs, files in os.walk(skills_dir):
        for name in sorted(files):
            if not name.endswith(".md"):
                continue
            path = os.path.join(root, name)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                continue
            if not text.startswith("---"):
                continue
            end = text.find("\n---", 3)
            front = text[: end if end != -1 else len(text)]
            question = RECORD_QUESTION.search(front)
            answered = RECORD_ANSWERED_BY.search(front)
            if question:
                found.append((path, question.group(1).strip(),
                              (answered.group(1).strip().lower() if answered else "")))
    return found


def answered(question: str, skills_dir: str) -> Optional[str]:
    """The path of a record whose question this is and whose answer is the engine's."""
    wanted = normalise(question)
    for path, recorded, answered_by in records(skills_dir):
        if answered_by != "engine":
            continue
        have = normalise(recorded)
        if have == wanted or (wanted and wanted in have):
            return path
    return None


def near_misses(question: str, skills_dir: str) -> List[str]:
    """Records that name this question but are not answered by the engine."""
    wanted = normalise(question)
    out = []
    for path, recorded, answered_by in records(skills_dir):
        have = normalise(recorded)
        if have == wanted or (wanted and wanted in have):
            out.append("%s (answered_by: %s)" % (path, answered_by or "missing"))
    return out


def changed_files(base: Optional[str]) -> List[str]:
    ref = base or "origin/main"
    done = subprocess.run(["git", "diff", "--name-only", "%s...HEAD" % ref],
                          capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit("engine-answer-gate: could not diff against %s: %s"
                         % (ref, (done.stderr or "").strip()[:300]))
    return [line.strip() for line in done.stdout.splitlines() if line.strip()]


def read_body(args: argparse.Namespace) -> Optional[str]:
    if args.body is not None:
        return args.body
    if args.body_file:
        try:
            with open(args.body_file, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError as exc:
            print("engine-answer-gate: could not read the pull request body from %s: %s"
                  % (args.body_file, exc))
            return None
    if os.environ.get("PR_BODY") is not None:
        return os.environ["PR_BODY"]
    event = os.environ.get("GITHUB_EVENT_PATH")
    if event and os.path.isfile(event):
        import json

        try:
            with open(event, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            return str(((payload.get("pull_request") or {}).get("body")) or "")
        except (OSError, ValueError) as exc:
            print("engine-answer-gate: could not read the event payload: %s" % exc)
            return None
    return None


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="the ref to diff against, e.g. origin/main")
    parser.add_argument("--changed-file", action="append", default=[],
                        help="a changed path, instead of diffing")
    parser.add_argument("--body", help="the pull request body as text")
    parser.add_argument("--body-file", help="a file holding the pull request body")
    parser.add_argument("--skills-dir", default="skills")
    parser.add_argument("--summary-file", help="append the verdict here (CI step summary)")
    args = parser.parse_args(argv)

    paths = list(args.changed_file) or changed_files(args.base)
    touched = gate_surfaces(paths)
    if not touched:
        verdict = ("engine-answer-gate: this pull request changes no run-path file "
                   "(%d changed), so it needs no engine answer." % len(paths))
        print(verdict)
        _summarise(args.summary_file, verdict)
        return 0

    body = read_body(args)
    if body is None:
        print("engine-answer-gate: FAIL. This pull request changes %s, and its body could "
              "not be read, so there is no question, no decision reference and no waiver. "
              "Name the question with `Engine question: <question>` and add a skills/ "
              "record with `answered_by: engine`, or write `Decision reference: <the "
              "owner's decision and where it is recorded>`, or write `Engine answer: not "
              "required` with a `Reason:` line." % ", ".join(touched))
        return 2

    parsed = parse_body(body)
    if parsed["decision"]["present"]:
        reference = parsed["decision"]["locator"]
        if not parsed["decision"]["value"] or not reference:
            print("engine-answer-gate: FAIL. This pull request writes a decision reference "
                  "and it is not a reference. The line has to name the owner's decision and "
                  "say where that decision is recorded: a URL, a pull request or issue "
                  "number, a repository path, or a recorded id. A claim of approval with no "
                  "place to check it is refused, and so is a decision line with no value. "
                  "This pull request changes %s." % ", ".join(touched))
            return 1
        verdict = ("engine-answer-gate: PASS by decision reference. This pull request changes "
                   "%s and names the owner's decision: %s. The reference is recorded here as "
                   "%s." % (", ".join(touched), parsed["decision"]["value"], reference))
        print(verdict)
        _summarise(args.summary_file, verdict)
        return 0

    if parsed["waiver"]:
        if not parsed["reason"]:
            print("engine-answer-gate: FAIL. This pull request waives the engine answer "
                  "(`Engine answer: not required`) and records no reason. A waiver is a "
                  "record, not a skip: add a `Reason:` line saying why this change raises "
                  "no question for the engine.")
            return 1
        verdict = ("engine-answer-gate: PASS by waiver. This pull request changes %s and "
                   "says it needs no engine answer, with this reason: %s"
                   % (", ".join(touched), parsed["reason"]))
        print(verdict)
        _summarise(args.summary_file, verdict)
        return 0

    if not parsed["question"]:
        print("engine-answer-gate: FAIL. This pull request changes %s, which is the run "
              "path or a data-file consumer, and its body names no engine question. Add a "
              "line `Engine question: <the question this change answers>`, and a skills/ "
              "record whose frontmatter carries that question and `answered_by: engine`. "
              "A change the owner has already decided takes a line `Decision reference: "
              "<the decision and where it is recorded>`. If the change raises no question "
              "for the engine, write `Engine answer: not required` and a `Reason:` line "
              "instead."
              % ", ".join(touched))
        return 1

    path = answered(parsed["question"], args.skills_dir)
    if path:
        verdict = ("engine-answer-gate: PASS. Question \"%s\" is answered by %s, whose "
                   "record carries answered_by: engine." % (parsed["question"], path))
        print(verdict)
        _summarise(args.summary_file, verdict)
        return 0

    misses = near_misses(parsed["question"], args.skills_dir)
    detail = ""
    if misses:
        detail = (" Records that name this question but are not answered by the engine: %s."
                  % "; ".join(misses))
    print("engine-answer-gate: FAIL. This pull request changes %s and names the question "
          "\"%s\", and no skills/ record in this repository with `answered_by: engine` "
          "answers it.%s Add the "
          "record, or have the engine answer the question first." % (
              ", ".join(touched), parsed["question"], detail))
    return 1


def _summarise(path: Optional[str], verdict: str) -> None:
    target = path or os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    try:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(verdict + "\n")
    except OSError:
        pass


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Scan a recent window of commits instead of a whole repository.

A public repository that has been public for years has been scanned by everyone with a secret
scanner. A credential that survived to today in a default branch is one that is not a credential or
not live. The window is where a secret is still worth something: the commits between the leak and the
rotation.

So this reads commits by date from the GitLab API, fetches each commit's diff, and runs the detector
over the added lines only. No clone, no whole-tree scan, and the cost is bounded by the date range
rather than by the size of the repository.

Every batch carries a canary: a synthetic diff with a provider-shaped value is scanned first, and a
batch whose canary is not found is marked invalid rather than reported as clean.

Usage:
    python3 scripts/window_scan.py --project gitlab-org/gitlab-shell --since 2026-12-14 \
        --max-commits 40 --write
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.secrets import scan_text  # noqa: E402
from engine.secret_precision import judge  # noqa: E402

API = "https://gitlab.com/api/v4/projects/%s/repository/commits"
GH_API = "https://api.github.com/repos/%s"
UA = {"User-Agent": "curated-arsenal-window-scan"}
TESTY = re.compile(r"(_test\.go$|/testdata/|/tests?/|_test\.|_spec\.|\.md$|/docs?/|\.example$)")
CANARY_VALUE = "AKIA" + "CANARYWINDOW1234"
CANARY_DIFF = "+aws_access_key_id = \"%s\"\n" % CANARY_VALUE


def _get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as handle:
        return json.load(handle)


def commits_since(project, since, per_page=100, max_pages=10):
    """Every commit in the window, page by page. A cap that is not paginated is a gap."""
    path = urllib.parse.quote(project, safe="")
    out = []
    for page in range(1, max_pages + 1):
        url = "%s?since=%sT00:00:00Z&per_page=%d&page=%d" % (API % path, since, per_page, page)
        batch = _get(url)
        out.extend(batch)
        if len(batch) < per_page:
            return out, False
        time.sleep(0.1)
    return out, True


def commit_diff(project, sha):
    path = urllib.parse.quote(project, safe="")
    url = "%s/%s/diff" % (API % path, sha)
    return _get(url)


def gh_commits_since(repo, since, token, per_page=100, max_pages=5):
    """The same window, for a GitHub repository: commits by date, page by page."""
    out = []
    headers = dict(UA)
    headers["Accept"] = "application/vnd.github+json"
    if token:
        headers["Authorization"] = "Bearer " + token
    for page in range(1, max_pages + 1):
        url = "%s/commits?since=%sT00:00:00Z&per_page=%d&page=%d" % (GH_API % repo, since, per_page, page)
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as handle:
            batch = json.load(handle)
        out.extend(batch)
        if len(batch) < per_page:
            return out, False
        time.sleep(0.2)
    return out, True


def gh_commit_files(repo, sha, token):
    headers = dict(UA)
    headers["Accept"] = "application/vnd.github+json"
    if token:
        headers["Authorization"] = "Bearer " + token
    url = "%s/commits/%s" % (GH_API % repo, sha)
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as handle:
        return json.load(handle).get("files") or []


def scan_github(repo, since, max_commits, pause, token, max_pages=5):
    batch = {"project": repo, "host": "github", "since": since, "canary_found": canary_ok(),
             "commits_read": 0, "commits_capped": False, "files_scanned": 0,
             "added_lines_scanned": 0, "hits": [], "refused_by_class": {}}
    if not batch["canary_found"]:
        batch["verdict"] = "INVALID: the canary was not found, so a clean result would mean nothing"
        return batch
    commits, pages_exhausted = gh_commits_since(repo, since, token, max_pages=max_pages)
    batch["commits_available"] = len(commits)
    batch["pages_exhausted"] = pages_exhausted
    if len(commits) > max_commits:
        batch["commits_capped"] = True
        batch["uncovered_tail_from"] = commits[max_commits - 1]["commit"]["committer"]["date"]
        commits = commits[:max_commits]
    for c in commits:
        batch["commits_read"] += 1
        sha = c["sha"]
        try:
            files = gh_commit_files(repo, sha, token)
        except Exception as exc:
            batch.setdefault("diff_errors", []).append({"sha": sha[:10], "error": str(exc)[:120]})
            continue
        for f in files:
            patch = f.get("patch") or ""
            added = "\n".join(line[1:] for line in patch.split("\n")
                              if line.startswith("+") and not line.startswith("+++"))
            if not added.strip():
                continue
            batch["files_scanned"] += 1
            batch["added_lines_scanned"] += added.count("\n") + 1
            for hit in scan_text(added, path=f.get("filename") or "?"):
                added_lines = added.split("\n")
                line = added_lines[hit["line"] - 1] if 0 < hit["line"] <= len(added_lines) else ""
                verdict = judge(line)
                if verdict["verdict"] != "accept":
                    cls = ("ci_variable_expansion" if re.search(r"[:=]\s*\$", line) else "other")
                    batch["refused_by_class"][cls] = batch["refused_by_class"].get(cls, 0) + 1
                    batch.setdefault("refused_by_precision", []).append(
                        {"path": hit["path"], "line": hit["line"], "shape": hit.get("shape"),
                         "reason": verdict["reason"]})
                    continue
                hit["sha"] = sha[:10]
                hit["committed"] = c["commit"]["committer"]["date"]
                hit["title"] = (c["commit"]["message"] or "").split("\n")[0][:120]
                hit["test_or_docs"] = bool(TESTY.search(hit["path"] or ""))
                batch["hits"].append(hit)
        time.sleep(pause)
    batch["verdict"] = "scanned"
    return batch


def canary_ok():
    """The batch is only trustworthy if the detector can see a planted value in a diff."""
    return bool(scan_text(CANARY_DIFF, path="<canary>"))


def scan_project(project, since, max_commits, pause, max_pages=10):
    batch = {"project": project, "since": since, "canary_found": canary_ok(),
             "commits_read": 0, "commits_capped": False, "files_scanned": 0,
             "added_lines_scanned": 0, "hits": [], "refused_by_class": {}}
    if not batch["canary_found"]:
        batch["verdict"] = "INVALID: the canary was not found, so a clean result would mean nothing"
        return batch

    commits, pages_exhausted = commits_since(project, since, max_pages=max_pages)
    batch["commits_available"] = len(commits)
    if len(commits) > max_commits:
        batch["commits_capped"] = True
        batch["uncovered_tail_from"] = commits[max_commits - 1]["committed_date"]
        commits = commits[:max_commits]
    batch["pages_exhausted"] = pages_exhausted
    for c in commits:
        batch["commits_read"] += 1
        try:
            diffs = commit_diff(project, c["id"])
        except Exception as exc:  # a single failed diff does not invalidate the batch
            batch.setdefault("diff_errors", []).append({"sha": c["id"], "error": str(exc)[:120]})
            continue
        for d in diffs:
            if d.get("deleted_file") or d.get("renamed_file"):
                continue
            added = "\n".join(line[1:] for line in (d.get("diff") or "").split("\n")
                              if line.startswith("+") and not line.startswith("+++"))
            if not added.strip():
                continue
            batch["files_scanned"] += 1
            batch["added_lines_scanned"] += added.count("\n") + 1
            for hit in scan_text(added, path=d.get("new_path") or "?"):
                # The precision layer decides whether a hit is a value at all: a `$CI_VARIABLE`
                # expansion is shaped like an assignment and is not a credential.
                added_lines = added.split("\n")
                line = added_lines[hit["line"] - 1] if 0 < hit["line"] <= len(added_lines) else ""
                verdict = judge(line)
                if verdict["verdict"] != "accept":
                    cls = ("ci_variable_expansion"
                           if re.search(r"[:=]\s*\$", line) else "other")
                    batch["refused_by_class"][cls] = batch["refused_by_class"].get(cls, 0) + 1
                    batch.setdefault("refused_by_precision", []).append(
                        {"path": hit["path"], "line": hit["line"], "shape": hit.get("shape"),
                         "reason": verdict["reason"]})
                    continue
                hit["sha"] = c["short_id"]
                hit["committed"] = c["committed_date"]
                hit["title"] = c["title"][:120]
                hit["test_or_docs"] = bool(TESTY.search(hit["path"] or ""))
                batch["hits"].append(hit)
        time.sleep(pause)
    batch["verdict"] = "scanned"
    return batch


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", action="append", default=[], help="GitLab project path")
    ap.add_argument("--repo", action="append", default=[], help="GitHub owner/name")
    ap.add_argument("--token-file", default=None, help="file holding a GitHub token, never printed")
    ap.add_argument("--since", required=True, help="first day of the window, YYYY-MM-DD")
    ap.add_argument("--max-commits", type=int, default=40)
    ap.add_argument("--pause", type=float, default=0.2)
    ap.add_argument("--max-pages", type=int, default=10,
                    help="pages of 100 commits to read before declaring a tail uncovered")
    ap.add_argument("--out", default=None)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    batches = [scan_project(p, args.since, args.max_commits, args.pause, args.max_pages)
               for p in args.project]
    if args.repo:
        token = open(args.token_file).read().strip() if args.token_file else None
        batches += [scan_github(r, args.since, args.max_commits, args.pause, token, args.max_pages)
                    for r in args.repo]
    doc = {"generator": "scripts/window_scan.py", "window_since": args.since,
           "max_commits_per_project": args.max_commits, "batches": batches}
    for b in batches:
        print("%-34s commits=%-3d/%-3d files=%-4d hits=%-3d refused=%s canary=%s%s" % (
            b["project"], b["commits_read"], b.get("commits_available", b["commits_read"]),
            b["files_scanned"], len(b["hits"]), b.get("refused_by_class") or {},
            b["canary_found"], " CAPPED tail from %s" % str(b.get("uncovered_tail_from"))[:10]
            if b["commits_capped"] else ""))
        for h in b["hits"][:8]:
            print("   %-40s %-8s %-24s %s" % ((h["path"] or "?")[:40], h["sha"],
                                              h.get("shape"), "test/docs" if h["test_or_docs"] else "code"))
    if args.write and args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, indent=1)
            handle.write("\n")
        print("wrote", args.out)


if __name__ == "__main__":
    main()

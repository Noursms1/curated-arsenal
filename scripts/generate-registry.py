#!/usr/bin/env python3
"""Generate the page's registry data from the repository, and check the page against it.

    python3 scripts/generate-registry.py --repo /path/to/curated-arsenal

Writes src/generated/registry.ts, and docs/capability-map.json in the repository,
which is the snapshot tests/test_capability_map.py compares against data/tools.json.

It also scans src/App.tsx for tool ids the page names and exits non-zero when one
is not in the registry, so the page cannot name a tool that does not exist. Every
number the page shows comes from here; none is typed by hand.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_TS = os.path.join(HERE, "src", "generated", "registry.ts")
OUT_SNAPSHOT = os.path.join("docs", "capability-map.json")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True).stdout.strip()


def load_tools(repo):
    with open(os.path.join(repo, "data", "tools.json"), encoding="utf-8") as handle:
        return json.load(handle)["tools"]


def registry_numbers(tools):
    live = [t for t in tools if not t.get("deprecated")]
    categories = {}
    for tool in live:
        categories[tool["category"]] = categories.get(tool["category"], 0) + 1
    groups = {t.get("function_group") for t in live}
    return {
        "ids": len(tools),
        "live": len(live),
        "retired": len(tools) - len(live),
        "categories": dict(sorted(categories.items(), key=lambda kv: (-kv[1], kv[0]))),
        "groups": len(groups),
    }


def skill_numbers(repo):
    root = os.path.join(repo, "skills", "re")
    if not os.path.isdir(root):
        return 0
    return sum(1 for name in os.listdir(root) if os.path.isfile(os.path.join(root, name, "SKILL.md")))


def class_numbers(repo):
    """Count the classes, and how many the library itself records as a lead."""
    sys.path.insert(0, repo)
    from engine import class_library  # noqa: PLC0415 - the repository supplies this module

    entries = class_library.CLASSES
    leads = sum(1 for entry in entries if class_library.completeness(entry)["state"] == "lead")
    return {"classes": len(entries), "leads": leads}


def fixture_numbers(repo):
    sys.path.insert(0, repo)
    from engine import controls  # noqa: PLC0415 - the repository supplies this module
    positives = len(controls.CONTROLS)
    negatives = sum(len(controls.negatives_for(t)) for t in controls.CONTROLS)
    two_sided = sum(1 for t in controls.CONTROLS if controls.negatives_for(t))
    return {
        "positives": positives,
        "negatives": negatives,
        "samples": positives + negatives,
        "twoSided": two_sided,
        "oneSided": positives - two_sided,
        "controls": sorted(controls.CONTROLS),
    }


def benchmark_numbers(repo, fixtures):
    """Read the committed measurement. The report counts classifications only, so the
    non-classifications are recovered from its own per-tool table."""
    path = os.path.join(repo, "docs", "BENCHMARK.md")
    if not os.path.isfile(path):
        return None
    raw = open(path, encoding="utf-8").read()
    # A superseded measurement is quoted verbatim inside a fenced block, and its rows are not
    # this run's rows. Read the live text only, or the two measurements are added together.
    text, fenced = [], False
    for line in raw.split("\n"):
        if line.startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            text.append(line)
    text = "\n".join(text)
    meta = {}
    for line in text.split("\n"):
        m = re.match(r"\| ([a-z ]+) \| (.+?) \|$", line)
        if m and m.group(1).strip() in ("commit", "measured", "dataset", "positives", "negatives"):
            meta[m.group(1).strip()] = m.group(2).strip().strip("`")
    # Only the per-tool table is the measurement. The report also has a fixture-hash table
    # whose rows look identical, so the section decides what counts as a measured tool.
    section, table = text, []
    for line in text.split("\n"):
        if line.startswith("## "):
            section = line
        if section.startswith("## Per tool") and line.startswith("| `"):
            table.append(line)
    cells = {"true positive": 0, "false negative": 0, "true negative": 0, "false positive": 0,
             "cannot_determine": 0, "test run failure": 0}
    for line in table:
        if not line.startswith("| `"):
            continue
        parts = [p.strip() for p in line.strip().strip("|").split("|")]
        if len(parts) < 6:
            continue
        positive, negative = parts[4], parts[5]
        for state in ("true positive", "false negative", "cannot_determine", "test run failure"):
            if positive == state:
                cells[state] += 1
        if negative.startswith("0 of"):
            cells["cannot_determine"] += 1
        else:
            silent, _, total = negative.partition(" of ")
            if silent.isdigit() and total.endswith("silent"):
                cells["true negative"] += int(silent)
                cells["false positive"] += int(total.split()[0]) - int(silent)
    measured = cells["true positive"] + cells["false negative"] + cells["true negative"] + \
        cells["false positive"] + cells["cannot_determine"] + cells["test run failure"]
    unmeasured = [c for c in fixtures["controls"] if c not in {line.split("`")[1] for line in table}]
    return {
        "commit": meta.get("commit", ""),
        "measured": meta.get("measured", ""),
        "dataset": meta.get("dataset", ""),
        "tp": cells["true positive"], "fn": cells["false negative"],
        "tn": cells["true negative"], "fp": cells["false positive"],
        "cannot": cells["cannot_determine"], "failed": cells["test run failure"],
        "classified": cells["true positive"] + cells["false negative"] + cells["true negative"] + cells["false positive"],
        "measuredSamples": measured,
        "reportPositives": int(meta.get("positives", 0) or 0),
        "reportNegatives": int(meta.get("negatives", 0) or 0),
        "unmeasuredControls": sorted(unmeasured),
    }


NON_TOOL_TOKENS = {
    # proof-pack tags
    "recomputed_from_supplied_apk", "observed_in_local_run", "quoted_from_policy_snapshot",
    "client_supplied_unverified",
    # verdicts and statuses
    "cannot_determine", "needs_credential", "needs_network", "verified_hackerone",
    # modules and files the page names
    "source_review", "policy_review", "class_library", "proof_pack", "mobile_intent_survey",
    "mobile_proof", "api_spec", "generate_registry", "program_brief", "program_profiles",
    "cve_mapping", "security_lab.py", "test_capability_map", "capability_map",
}


def CLASS_IDS(repo):
    path = os.path.join(repo, "engine", "class_library.py")
    if not os.path.isfile(path):
        return []
    return re.findall(r'"id": "([a-z_]+)"', open(path, encoding="utf-8").read())


def cited_ids(page):
    text = open(page, encoding="utf-8").read()
    tokens = set(re.findall(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b", text))
    return sorted(tokens)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="path to the curated-arsenal checkout")
    parser.add_argument("--page", default=os.path.join(HERE, "src", "App.tsx"))
    args = parser.parse_args()

    tools = load_tools(args.repo)
    ids = {t["id"] for t in tools}
    numbers = registry_numbers(tools)
    fixtures = fixture_numbers(args.repo)
    classes = class_numbers(args.repo)
    skills = skill_numbers(args.repo)
    bench = benchmark_numbers(args.repo, fixtures)

    # A token shaped like one of our ids is only a mistake when it is in neither the
    # registry nor the page's documented non-tool vocabulary below.
    allowed = set(CLASS_IDS(args.repo)) | NON_TOOL_TOKENS
    unknown = [token for token in cited_ids(args.page) if token not in ids and token not in allowed]

    data = {
        "generatedAt": datetime.date.today().isoformat(),
        "commit": git(args.repo, "rev-parse", "--short", "HEAD") or "unknown",
        "commitFull": git(args.repo, "rev-parse", "HEAD") or "unknown",
        "commitDate": git(args.repo, "log", "-1", "--format=%ci") or "",
        "registry": numbers,
        "skills": skills,
        "classes": classes,
        "fixtures": fixtures,
        "benchmark": bench,
        "liveIds": sorted(t["id"] for t in tools if not t.get("deprecated")),
        "retiredIds": sorted(t["id"] for t in tools if t.get("deprecated")),
    }

    os.makedirs(os.path.dirname(OUT_TS), exist_ok=True)
    with open(OUT_TS, "w", encoding="utf-8") as handle:
        handle.write("// Generated by scripts/generate-registry.py from %s at %s. Do not edit.\n"
                     % (args.repo, data["commit"]))
        handle.write("export const registryData = %s as const;\n" % json.dumps(data, indent=4, sort_keys=True))

    snapshot = {
        "commit": data["commit"],
        "generated_at": data["generatedAt"],
        "registry": numbers,
        "skills": skills,
        "classes": classes,
        "fixtures": {k: v for k, v in fixtures.items() if k != "controls"},
        "live_ids": sorted(t["id"] for t in tools if not t.get("deprecated")),
        "retired_ids": sorted(t["id"] for t in tools if t.get("deprecated")),
    }
    with open(os.path.join(args.repo, OUT_SNAPSHOT), "w", encoding="utf-8") as handle:
        json.dump(snapshot, handle, indent=2, sort_keys=True)
        handle.write("\n")

    if unknown:
        print("the page names ids that are not in the registry: %s" % ", ".join(unknown), file=sys.stderr)
        return 1

    print(json.dumps({"wrote": OUT_TS, "snapshot": OUT_SNAPSHOT, "commit": data["commit"],
                      "ids": numbers["ids"], "live": numbers["live"], "samples": fixtures["samples"],
                      "benchmark": bench}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

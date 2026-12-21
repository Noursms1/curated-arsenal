# -*- coding: utf-8 -*-
"""Give every row of a program's ineligible list a class id, or mark it unmapped.

The filter indexes those rows by class id. A row with no class id is invisible
to it, so a tool whose output is exactly that row's class passes. This script
makes the invisibility countable instead of silent: it writes `class` on every
row, and `unmapped_reason` where no library class stands for the line.

Run it after transcribing a policy section, and again after any revision of the
policy. A new line with no entry in config/ineligible_class_map.json is left
unindexed on purpose, so the coverage report shows it and the filter refuses to
pass anything against that program until someone decides.

    python -m scripts.map_ineligible_classes --check     # report only, exit 1 if any row is unindexed
    python -m scripts.map_ineligible_classes --write     # write the class ids into the profile file
"""
from __future__ import annotations

import argparse
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILES_PATH = os.path.join(BASE_DIR, "config", "program_profiles.json")
MAP_PATH = os.path.join(BASE_DIR, "config", "ineligible_class_map.json")


def load_map(path: str = MAP_PATH) -> dict:
    with open(path, "r", encoding="utf-8") as stream:
        document = json.load(stream)
    entries = document.get("entries") or []
    # The same line appears under two sections (certificate pinning, obfuscation,
    # runtime hacking), so the key is the pair and not the quote alone.
    return {(entry.get("applies_to"), entry.get("quote")): entry for entry in entries}


def coverage(profile: dict) -> dict:
    rows = profile.get("ineligible") or []
    mapped = [row for row in rows if str(row.get("class") or "").strip() not in ("", "unmapped")]
    unmapped = [row for row in rows if str(row.get("class") or "").strip() == "unmapped"]
    unindexed = [row for row in rows if not str(row.get("class") or row.get("id") or "").strip()]
    return {"rows": len(rows), "mapped": len(mapped), "unmapped": len(unmapped), "unindexed": len(unindexed)}


def apply_to(profile: dict, table: dict) -> dict:
    for row in profile.get("ineligible") or []:
        entry = table.get((row.get("applies_to"), row.get("quote")))
        if not entry:
            continue
        row["class"] = entry["class"]
        if entry["class"] == "unmapped":
            row["unmapped_reason"] = entry["reason"]
        else:
            row.pop("unmapped_reason", None)
    return profile


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write the class ids into the profile file")
    parser.add_argument("--check", action="store_true", help="report coverage and exit 1 if any row is unindexed")
    args = parser.parse_args(argv)

    with open(PROFILES_PATH, "r", encoding="utf-8") as stream:
        document = json.load(stream)
    table = load_map()
    programs = document.get("programs") or {}
    totals = {"rows": 0, "mapped": 0, "unmapped": 0, "unindexed": 0}
    for handle in sorted(programs):
        profile = programs[handle]
        apply_to(profile, table)
        cov = coverage(profile)
        for key in totals:
            totals[key] += cov[key]
        print("%-12s rows %3d  mapped %3d  unmapped %3d  unindexed %3d"
              % (handle, cov["rows"], cov["mapped"], cov["unmapped"], cov["unindexed"]))
    print("%-12s rows %3d  mapped %3d  unmapped %3d  unindexed %3d"
          % ("TOTAL", totals["rows"], totals["mapped"], totals["unmapped"], totals["unindexed"]))

    if args.write:
        with open(PROFILES_PATH, "w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        print("written:", PROFILES_PATH)
    if args.check and totals["unindexed"]:
        print("FAIL: %d row(s) carry no class id; the filter will refuse to pass "
              "against those programs until each is mapped or marked unmapped" % totals["unindexed"])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Write the mirror table in docs/HUNT-STATE.md from the case files, so it cannot go stale.

    python3 scripts/hunt_state.py --write

The prose in that document is written by hand; the table is not. Everything between the generated
markers comes from cases/<handle>-mirrors.json, which is what the scanner actually recorded.
"""
import argparse
import glob
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "HUNT-STATE.md")
BEGIN = "<!-- generated:begin -->"
END = "<!-- generated:end -->"


def table():
    lines = ["| surface | path | status | bytes | hsts | csp | x-frame-options | server |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for path in sorted(glob.glob(os.path.join(ROOT, "cases", "*-mirrors.json"))):
        data = json.load(open(path))
        for row in data.get("rows", []):
            url = row["url"]
            surface = url.split("//")[-1].split("/")[0]
            tail = "/" + "/".join(url.split("//")[-1].split("/")[1:])
            if row.get("control"):
                tail += " (control: a path that cannot exist)"
            if "error" in row:
                lines.append("| `%s` | `%s` | - | - | - | - | - | %s |"
                             % (surface, tail, row["error"].split(":")[0]))
                continue
            h = row.get("headers") or {}
            lines.append("| `%s` | `%s` | %d | %s | %s | %s | %s | %s |" % (
                surface, tail, row["status"], format(row["bytes"], ","),
                "yes" if h.get("strict-transport-security") else "no",
                "yes" if h.get("content-security-policy") else "no",
                "yes" if h.get("x-frame-options") else "no",
                row.get("server") or "-"))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    body = BEGIN + "\n" + table() + "\n" + END
    text = open(DOC).read()
    if BEGIN in text and END in text:
        head, rest = text.split(BEGIN, 1)
        _, tail = rest.split(END, 1)
        text = head + body + tail
    else:
        text = text.rstrip() + "\n\n" + body + "\n"
    if args.write:
        open(DOC, "w").write(text)
        print("wrote the mirror table into docs/HUNT-STATE.md")
    else:
        print(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

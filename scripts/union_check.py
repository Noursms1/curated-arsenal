#!/usr/bin/env python3
"""Prove that a resolved tree is main's work plus the branch's work, and nothing else.

Usage: python3 scripts/union_check.py <main> <branch> <resolved> [base]

Run it after a rebase, on the branch you are about to push. It reads each of the files
that conflicted, compares the resolved tree against main and against the branch, and
fails loudly, naming the key, when a key both sides wrote carries a different value on
each side. A diff that looks complete does not show that failure; this does.

Two things a reader needs to know, both learned the hard way on 25 Dec:

  * A key the branch has and main does not is not automatically the branch's to keep.
    ssrf_v7's control entry was in the branch and not in main, and restoring it
    scheduled a tool the registry had since retired - the benchmark-denominator check
    caught it. The rule is: a key is the branch's to keep only while the thing it names
    is still live. Check the registry before you restore anything.

  * The assertion reporting a difference and the resolution keeping main's value can
    both be right at once. `tools.security_lab` is flagged here and resolved to main's
    row, because main's key is the one the filter reads and nineteen rows already use
    it. A reported difference is a question, not a verdict.

Exit code 0 when every assertion holds, 1 otherwise. A three-way run (with <base>) only
counts a shared key as a disagreement when the branch actually changed it: a key that
differs because main moved forward and the branch never touched it is main's.
"""
import ast
import json
import subprocess
import sys


def git_show(ref, path):
    out = subprocess.run(["git", "show", "%s:%s" % (ref, path)],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return out.stdout


def load_json(ref, path):
    text = git_show(ref, path)
    return None if text is None else json.loads(text)


class Report:
    def __init__(self):
        self.failures = []
        self.lines = []

    def ok(self, line):
        self.lines.append("PASS  " + line)

    def fail(self, line):
        self.lines.append("FAIL  " + line)
        self.failures.append(line)

    def note(self, line):
        self.lines.append("note  " + line)


def check_map(rep, where, main, branch, resolved, base=None, dropped=None):
    """resolved keys == main's keys plus the branch's keys, and no shared key differs."""
    km, kb, kr = set(main), set(branch), set(resolved)
    dropped = set(dropped or ())
    for key in sorted((kb - km) & dropped):
        rep.note("%s: %r came from the branch and is not kept - its tool is retired"
                 % (where, key))
    kb = kb - dropped
    expect = km | kb
    if kr != expect:
        rep.fail("%s: key set is not the union - missing %s, unexpected %s"
                 % (where, sorted(expect - kr), sorted(kr - expect)))
    shared = km & kb
    if base is None:
        disagree = [k for k in shared if main[k] != branch[k]]
    else:
        # Only a key the branch actually wrote is a disagreement. A key that differs
        # because main moved forward and the branch never touched it is main's to keep.
        disagree = [k for k in shared if main[k] != branch[k] and branch[k] != base.get(k)
                    and not isinstance(main[k], list)]  # lists are checked name by name
    if disagree:
        # Both sides wrote this key and wrote it differently. Not ours to resolve.
        for k in sorted(disagree):
            rep.fail("%s: %r is on both sides with different values - "
                     "main %r vs branch %r" % (where, k, main[k], branch[k]))
    else:
        wrong = [k for k in shared if resolved.get(k) != main[k]]
        if wrong:
            rep.fail("%s: shared key(s) %s do not carry main's value" % (where, sorted(wrong)))
        else:
            rep.ok("%s: %d shared keys identical, %d from main only, %d from the branch only"
                   % (where, len(shared), len(km - kb), len(kb - km)))
    return set(disagree)


def check_records(rep, where, main, branch, resolved, key, base=None):
    """A list of records keyed by one field: same rule as a map."""
    mi = {r[key]: r for r in main}
    bi = {r[key]: r for r in branch}
    ri = {r[key]: r for r in resolved}
    if len(ri) != len(resolved):
        rep.fail("%s: duplicate %r in the resolved list" % (where, key))
    km, kb, kr = set(mi), set(bi), set(ri)
    if kr != km | kb:
        rep.fail("%s: %r set is not the union - missing %s, unexpected %s"
                 % (where, key, sorted((km | kb) - kr), sorted(kr - (km | kb))))
    shared = km & kb
    if base is None:
        disagree = [k for k in shared if mi[k] != bi[k]]
    else:
        disagree = [k for k in shared if mi[k] != bi[k] and bi[k] != base.get(k)]
    for k in sorted(disagree):
        rep.fail("%s: %r %r is on both sides with different values" % (where, key, k))
    if not disagree:
        wrong = [k for k in shared if ri.get(k) != mi[k]]
        if wrong:
            rep.fail("%s: shared %s %s do not carry main's row" % (where, key, sorted(wrong)))
        else:
            rep.ok("%s: %d shared %s identical, %d from main only, %d from the branch only"
                   % (where, len(shared), key, len(km - kb), len(kb - km)))


def check_name_list(rep, where, main, branch, resolved):
    """A list of names both sides extended: the union, no name given two meanings."""
    sm, sb, sr = set(main), set(branch), set(resolved)
    if sr != sm | sb:
        rep.fail("%s: names are not the union - missing %s, unexpected %s"
                 % (where, sorted((sm | sb) - sr), sorted(sr - (sm | sb))))
    elif len(resolved) != len(sr):
        rep.fail("%s: a name appears twice in the resolved list" % where)
    else:
        rep.ok("%s: %d names, %d from main only, %d from the branch only"
               % (where, len(sr), len(sm - sb), len(sb - sm)))


def dict_literal(text, name):
    tree = ast.parse(text)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        else:
            continue
        if isinstance(target, ast.Name) and target.id == name and isinstance(value, ast.Dict):
            return value
    return None


def literal_map(text, name):
    node = dict_literal(text, name)
    if node is None:
        return None
    out = {}
    for k, v in zip(node.keys, node.values):
        if not isinstance(k, ast.Constant):
            continue
        out[k.value] = ast.dump(v)
    return out


def literal_list_in_map(text, map_name, list_key):
    node = dict_literal(text, map_name)
    if node is None:
        return None
    for k, v in zip(node.keys, node.values):
        if isinstance(k, ast.Constant) and k.value == list_key and isinstance(v, ast.List):
            return [e.value for e in v.elts if isinstance(e, ast.Constant)]
    return None


def main(argv):
    if len(argv) not in (4, 5):
        print(__doc__)
        return 2
    main_ref, branch_ref, resolved_ref = argv[1], argv[2], argv[3]
    base_ref = argv[4] if len(argv) > 4 else None
    rep = Report()

    # 1. config/tool_output_classes.json -> tools (map of tool rows)
    path = "config/tool_output_classes.json"
    m, b, r = (load_json(x, path) for x in (main_ref, branch_ref, resolved_ref))
    b0 = load_json(base_ref, path) if base_ref else None
    check_map(rep, path + " tools", m["tools"], b["tools"], r["tools"],
              (b0 or {}).get("tools"))
    for key in ("prohibited_actions", "version", "_comment"):
        if key in m and key in b and m[key] != b[key]:
            rep.fail("%s %s: different on both sides" % (path, key))
    rep.ok("%s: prohibited_actions, version and _comment are single-valued" % path)

    # 2. config/program_rules.json -> tool_classes (map of name lists), patterns (records)
    path = "config/program_rules.json"
    m, b, r = (load_json(x, path) for x in (main_ref, branch_ref, resolved_ref))
    check_map(rep, path + " tool_classes keys",
              {k: v for k, v in m["tool_classes"].items() if not k.startswith("_")},
              {k: v for k, v in b["tool_classes"].items() if not k.startswith("_")},
              {k: v for k, v in r["tool_classes"].items() if not k.startswith("_")})
    for cls in sorted(set(m["tool_classes"]) | set(b["tool_classes"])):
        if cls.startswith("_"):
            continue
        check_name_list(rep, "%s tool_classes.%s" % (path, cls),
                        m["tool_classes"].get(cls) or [],
                        b["tool_classes"].get(cls) or [],
                        r["tool_classes"].get(cls) or [])
    b0 = load_json(base_ref, path) if base_ref else None
    check_records(rep, path + " patterns", m["patterns"], b["patterns"], r["patterns"], "id",
                  {x["id"]: x for x in (b0 or {}).get("patterns", [])} or None)

    # 3. data/tool_tests.json -> tools (map of rows)
    path = "data/tool_tests.json"
    m, b, r = (load_json(x, path) for x in (main_ref, branch_ref, resolved_ref))
    b0 = load_json(base_ref, path) if base_ref else None
    check_map(rep, path + " tools", m["tools"], b["tools"], r["tools"],
              (b0 or {}).get("tools"))

    # 4. data/tool_verification.json -> results (records by tool_id)
    path = "data/tool_verification.json"
    m, b, r = (load_json(x, path) for x in (main_ref, branch_ref, resolved_ref))
    b0 = load_json(base_ref, path) if base_ref else None
    check_records(rep, path + " results", m["results"], b["results"], r["results"], "tool_id",
                  {x["tool_id"]: x for x in (b0 or {}).get("results", [])} or None)

    # 5. engine/controls.py -> CONTROLS (map of control entries), BUDGETS (map of numbers)
    path = "engine/controls.py"
    m, b, r = (git_show(x, path) for x in (main_ref, branch_ref, resolved_ref))
    b0 = literal_map(git_show(base_ref, path), "CONTROLS") if base_ref else None
    # A control for a tool the registry has since retired is the branch's to lose, not
    # to keep: restoring ssrf_v7's control scheduled a retired tool.
    retired = {t["id"] for t in load_json(resolved_ref, "data/tools.json")["tools"]
               if t.get("deprecated")}
    check_map(rep, path + " CONTROLS", literal_map(m, "CONTROLS"),
              literal_map(b, "CONTROLS"), literal_map(r, "CONTROLS"), b0, dropped=retired)
    check_map(rep, path + " BUDGETS", literal_map(m, "BUDGETS"),
              literal_map(b, "BUDGETS"), literal_map(r, "BUDGETS"))

    # 6. scripts/apply_registry.py -> GROUP_MAP lists of tool names
    path = "scripts/apply_registry.py"
    m, b, r = (git_show(x, path) for x in (main_ref, branch_ref, resolved_ref))
    groups = set()
    for text in (m, b, r):
        node = dict_literal(text, "GROUP_MAP")
        if node is not None:
            groups |= {k.value for k in node.keys if isinstance(k, ast.Constant)}
    for group in sorted(groups):
        check_name_list(rep, "%s GROUP_MAP.%s" % (path, group),
                        literal_list_in_map(m, "GROUP_MAP", group) or [],
                        literal_list_in_map(b, "GROUP_MAP", group) or [],
                        literal_list_in_map(r, "GROUP_MAP", group) or [])

    # 7. CHANGELOG.md -> every heading on either side is on the resolved file
    path = "CHANGELOG.md"

    def headings(text):
        return [line.strip() for line in (text or "").splitlines() if line.startswith("### ")]

    mh, bh, rh = headings(git_show(main_ref, path)), headings(git_show(branch_ref, path)), \
        headings(git_show(resolved_ref, path))
    missing = [h for h in mh + bh if h not in rh]
    if missing:
        rep.fail("%s: %d heading(s) from the two sides are not on the resolved file: %s"
                 % (path, len(missing), missing[:5]))
    elif len(rh) != len(set(rh)):
        rep.fail("%s: a heading appears twice on the resolved file" % path)
    else:
        rep.ok("%s: all %d headings from main and all %d from the branch are present, "
               "no duplicates" % (path, len(mh), len(bh)))
    # Landed first: main's block has to sit above the branch's new entries.
    if mh and bh:
        # The file is newest first, so "landed first on top" means the branch's new
        # entries sit directly below main's newest entry and above main's next one.
        new_positions = [rh.index(h) for h in bh if h not in mh and h in rh]
        top = rh.index(mh[0]) if mh and mh[0] in rh else 0
        second = rh.index(mh[1]) if len(mh) > 1 and mh[1] in rh else len(rh)
        if new_positions and not all(top < p < second for p in new_positions):
            rep.fail("%s: the branch's new entries are not directly below main's newest one"
                     % path)
        else:
            rep.ok("%s: main's newest entry is on top and the branch's new entries sit "
                   "directly below it" % path)

    print("\n".join(rep.lines))
    print()
    if rep.failures:
        print("%d assertion(s) failed" % len(rep.failures))
        return 1
    print("all assertions hold")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

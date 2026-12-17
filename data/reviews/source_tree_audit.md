# Source Tree Audit

Scans a source tree you maintain for likely literal credentials, private-key headers and a fixed set of risky Python calls, and matches exact dependency pins against a local advisory snapshot. The report names the rule and the line, never the matched value.

- **Group:** `build_audit`
- **Verified:** works - ran against a synthetic source tree and printed the findings report
- **Checked:** 2026-12-17 by `scripts/verify_tools.py` against a local target
- **Example:** `python source_tree_audit.py ./src --advisories advisories.json`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a synthetic tree written in
`scripts/verify_tools.py` (`synthetic_source_tree()`) holding one placeholder
credential, one `eval`, one pinned requirement and one lockfile entry, plus a
synthetic advisory list that matches two of them. The tool's own tests check
that the placeholder value never reaches stdout. No real source tree, no real
credential, no program asset.

## Limits

No dataflow and no cross-file resolution: a warning is not proof of a
vulnerability, and no warning is not proof of safety. The Python rules are a
fixed list (direct `eval`/`exec`, `pickle.loads`, common `subprocess` shell
calls, SQL built by concatenation) and do not cover other languages. Dependency
matching is exact-version only, against a local list you supply: it cannot tell
you whether a real dependency is affected unless your snapshot says so, and the
snapshot's age is your problem, not the tool's. Binary files, symlinks,
generated and vendor directories and unsupported extensions are skipped, and the
report lists what was skipped and whether a size or count cap was reached.

# The three intentional failing cases

Written before the map, the boundary registry or the gate exists, in the owner's order
(29 Dec 2026): the fixtures come first, and each one fails by its own named reason.

| case | where | the change | the failure it must produce |
|---|---|---|---|
| 1 | `case_1_manifest_omits_app/` | `engine/inventory.py`, with a manifest that omits `app.py` | `mandatory_path_missing`, naming `app.py` |
| 2 | `case_2_scope_rule_without_sentence/` | a new rule id emitted by `engine/program_scope.py`, with no registered sentence | `scope_rule_without_registered_sentence`, naming the rule id |
| 3 | `Noursms1/People-and-empires`, `proposals/impact_closure/` | a constant changed in the values file, with no inventory row | `constant_without_inventory_row`, naming the constant |

Case 3 is the portability case: it is not a condition on the Arsenal experiment, it is the
same shape carried to a repository whose constants are not Python. It lives there because
the constants do.

The register beside case 2 rests on a classification written before it was designed:
`case_2_scope_rule_without_sentence/CLASSIFICATION.md` decides whether `aws_ip_space_unread`
is a rule missing from `rules_for` or a state that belongs outside it, and the register's
`kind` field is that decision, not a label added afterwards.

## "Fails by the named reason"

A case does not pass by failing. It passes when the check answers with **this code** and
**this subject**: `mandatory_path_missing` naming `app.py`, not "the check said no"; not a
missing script, not an unreadable tree, not a fixture that rotted. Those are different
failures and each is named as itself (`check_absent`, `check_unreadable`, `fixture_stale`),
so a red case cannot be read as a caught one.

Today no check exists, so `tests/test_impact_closure_fixtures.py` records each case as an
expected failure whose reason is the code it is waiting for. The xfail is raised inside the
test, not declared on it: the day a check exists, the assertion runs for real, and a gate
that answers the wrong thing is a red test rather than an expected one.

## The contract each check has to honour

The fixtures call these, so these are the names and the flags the check must carry. Each
prints one JSON object on stdout and exits 0 when the tree passes, 1 when it does not:

```
python3 scripts/impact_closure.py  --check --tree <dir> --changed <changed.json> --manifest <manifest.json> --json
python3 scripts/scope_sentences.py --check --tree <dir> --register <register.json> --json
python3 tools/constant_inventory.py --check --tree <dir> --json            # People-and-empires
```

A failure is `{"ok": false, "code": "<name>", "path": "<the subject>", "detail": "<one sentence>"}`.
`--tree` is not decoration: a check that can only read its own working copy cannot be shown
a change without editing the repository, and a fixture that edits the repository is not a
fixture.

## The manifest, and why each path is there

A path with a reason is a declaration, not a sentence: `type` comes from a closed list, the
evidence has to resolve in the tree, and `why` is the explanation on top of them.

```
{
  "changed": ["engine/inventory.py"],
  "traced": [{"path": "engine/inventory_child.py", "type": "import",
              "evidence": {"symbol": "engine.inventory_child.inventory", "line": 28}, "why": "..."}],
  "boundaries": [{"id": "job:declared_handle",
                  "producer": "app.py", "producer_evidence": {"symbol": "app._inventory_child_report:declared_handle", "line": 5176},
                  "consumer": "engine/inventory_child.py", "consumer_evidence": {"symbol": "engine.inventory_child.run_job:declared_handle", "line": 51}}],
  "unknowns": []
}
```

**Evidence is symbol-first, and the line is a hint.** The check resolves the symbol; the
`line` is optional and its drift is a warning, not a failure - a line number moves under
unrelated commits, and a gate that fails on that is a gate nobody can keep green. For a job
field the evidence is the function plus the field (`app._inventory_child_report:declared_handle`),
because the field is what the link is about and the function is where it is set.

Closed list of link types: `import`, `call`, `route`, `job_field`, `env_var`,
`child_process`, `data_file`, `generated_doc`, `test`. A module-name string constant - the
`module="engine.inventory_child"` form `runner.run_tool` takes - is a `child_process` link,
because the import graph does not carry it.

## The named failures these three cases use

| code | means |
|---|---|
| `mandatory_path_missing` | a path the closure reaches is not in the manifest's `traced` and is not declared unknown |
| `scope_rule_without_registered_sentence` | the module can emit a rule id that the register does not carry |
| `rule_registered_as_rule_but_absent_from_rules_for` | a row says `policy_rule` or `app_addition` and `rules_for` does not name it |
| `rule_state_registered_as_rule` | a row says `rule_state` and `rules_for` names it, so it is a rule |
| `rule_state_without_parent_rule` | a state's `parent_rule` is not an id `rules_for` names |
| `constant_without_inventory_row` | the values file carries a constant the inventory has no row for |

The check's own failures, kept apart so a red case is never read as a caught one:
`check_absent` (the script is not in the tree), `check_unreadable` (it ran and printed
something that is not a verdict), `fixture_stale` (the anchor a case edits no longer occurs
exactly once, so the case can no longer say anything).

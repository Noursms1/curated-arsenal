# Refused plans: sixteen documents this loader will not read

A plan is a record of a run, and the rules that read it changed after most of these were
written. Every hash below is a plan document that was generated, approved and used under the
rules in force at its commit, and that the loader in this tree refuses today. **Their review
record is not re-verifiable under the current rules**: a reader who wants to check what was
approved has to read the document at the commit named beside it, with the code of that
commit, because this code will not load it.

The plan bytes are not in this tree. A plan-shaped file in a checkout is a plan-shaped file
to every check that looks for one, and a document that describes a run is not the run's
source. The hashes are here so that a reader holding a copy can say which one they hold.
| plan sha256 | code commit | plan version | refused by |
| --- | --- | --- | --- |
| `15003b67f8a1ef56082040a890e58d599bc45ef6aa9b1a8b382a4329ea272392` | `f73ed7e244617854dd8b95a036af219c5f1204f6` | 3 | `created_at`, `guard_row_counts`, `instrument_missing`, `instrument_write` |
| `158e78e6a871906c6a50fa48e012dbd835ed0bdab5bcef5f9739eb6ba86b20d1` | `d83c706414a90135a38bcd9083a47c9668f65042` | 3 | `instrument_missing`, `instrument_write` |
| `162a0c08c18e3acd916dbea3baae1d0195651bbb6e18d73713cd0d83dc6763c8` | `05df6044df18d9add57b85e828e0d90f65f593ee` | 3 | `attempts`, `created_at`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `release_conditions` |
| `3f5b83a1520124f0d6a663194388220c9f371aabd60c435252bbd6ab52d5e4ce` | `215e535d1cde4be0bc10e07f2ee1475740af51ca` | 3 | `attempts`, `created_at`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `release_conditions` |
| `47ed1e36c6d03a6d544e90e4a5b4dcd9582d8a851fa4c2a55c44ceea4af78183` | `b5eeef1eec1965703ca82c3f198ab8df587947b2` | 2 | `attempts`, `created_at`, `denominator`, `expected_connections`, `expected_hosts`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `missing_field`, `plan_version`, `release_conditions` |
| `49fe71a4e3f67e759962283cbc5893675054dd10c64f4c1fb11e13cfd9ecf401` | `0b5f30874e11ae8abab4a88b5ca543239752f58e` | 3 | `attempts`, `created_at`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `release_conditions` |
| `66d25c165518c2d644ee55c1a74312f95d0549f6e6e795592c937c04657b3752` | `6873a5b17433ebf40f95a4dfdec8b72985956c05` | 2 | `attempts`, `created_at`, `denominator`, `expected_connections`, `expected_hosts`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `missing_field`, `plan_version`, `release_conditions` |
| `815eb95f317f49ba37b6b1914402184a3c3e41943eb13061fdb86705d30aebf4` | `d7bd9bee23c7cf539e3b8fbad66b47dcdb217819` | 3 | `created_at`, `instrument_missing`, `instrument_write` |
| `a869c8c56429a9b7905cd8ed237e5580ebc275bd79f0298b1f01c17edf585553` | `9476ce089e5033d07a56b1cf21c724b3859c2596` | 2 | `attempts`, `created_at`, `denominator`, `expected_hosts`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `missing_field`, `plan_version`, `release_conditions` |
| `ace6152f274cd3eb98c1e0a8404aebea4fc9bda3f8c00cdb8133a8139cf4777b` | `f21b4eda55fd24c65e212e931c274f23939eea51` | 2 | `attempts`, `created_at`, `denominator`, `expected_connections`, `expected_hosts`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `missing_field`, `plan_version`, `release_conditions` |
| `b3fc638fda2dddf40f121c8bfde5bb36547f88536851bd65c0db6b452a04bd08` | `64f4b78889be6e57842a83329e3e9396cc0dd222` | 3 | `attempts`, `created_at`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `release_conditions` |
| `c9864e5b700df8d95fa3c134b87b94a4cc52adea89c58287f0129f035829dea4` | `8ede73409ab00632327220e3c53403f6d3874511` | 3 | `created_at`, `guard_row_counts`, `instrument_missing`, `instrument_write` |
| `d4b4dc746b1d97763f4cee5ea0a1659f60fcc5fc3d76020343640602567c4166` | `62226ef2dfe3bfe231b16778fd35a367e04e984c` | 2 | `attempts`, `created_at`, `denominator`, `expected_hosts`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `missing_field`, `plan_version`, `release_conditions` |
| `dac72232e2f31017d6c75446ac616218177e42ea32ac4b57b84d87cd32eb18a1` | `e97f0e8909c89cdd95992e433178cc1281922c7f` | 3 | `instrument_missing`, `instrument_write` |
| `e1dfe643b543fd6acf52e55664fd9b75924f48e6a57c9287285513638d02a4e5` | `81b7f9fcfb5b6db9484fd5ebbcbdf773f438a72a` | 3 | `created_at`, `guard_row_counts`, `instrument_missing`, `instrument_write`, `release_conditions` |
| `ff0512d285d64d64da9d5acf0e9ba4a453f91928426acbd86ca6a7ae3ad6b3fe` | `d7bd9bee23c7cf539e3b8fbad66b47dcdb217819` | 3 | `created_at`, `instrument_missing`, `instrument_write` |

## What the reasons are, and which are which
**The fourteen with `created_at` inside them.** A plan carries a timestamp in the document,
and the hash covers the document, so the same content hashed differently every time it was
generated: a hash that cannot be reproduced from content is not a hash anyone can approve.
That field was removed from the plan and the generation time moved beside it
(`generated.json`). 14 of the 16 documents below carry it, and every one of them is refused
for that reason among others. The one that does not carry it is `158e78e6`.
**Five are `plan_version` 2.** They were written before the attempt ledger, the release
conditions and the declared guard-row counts existed, and they lack fields those rules
require. A version number that did not move while fields were added is why they are listed
one at a time rather than as a group.

The implication, stated here rather than left in place: a plan's version number is not a
rule-set identifier. Documents 2 through 11 in the table below were written under one
version number and are read differently by the code that carries that number today, so
`plan_version` says which era a document came from and not which rules it satisfies. The
next plan must either carry a version that moves whenever a rule moves - a number bumped in
the same commit as the rule, so a document written before the rule is refused by a number
rather than by a field it happens to lack - or carry the hash of the rule set it was
written for, computed over the schema, the field declarations, the guard lists and the
validation codes, so that the code can say which rules it is applying and a reader can see
that the two agree. The first is a discipline and depends on someone remembering; the
second is a fact in the document. Either way the choice is made before the measurement plan
is generated, because the measurement plan is the first document that has to be readable
under the rules it will be approved with.
**`dac72232` is the sixteenth, and its reason is its own.** It was readable under the rule
it was generated by - it is the plan the benchmark package was proved with - and it is
refused from the moment `instrument_sha256` became required. It binds the instrument that
measures and not the subject measured, so the loader will not read it. It is listed here
rather than left out: a refused plan that is quietly missing from the list of refused plans
is the omission this file exists to prevent.
## Why not read them anyway
Because reading one would mean running it under rules it was not written for, and the
refusal is the only thing that says so. The documents are held by the person who approved
them, and the commit beside each hash is where their content can be checked.

# Is `aws_ip_space_unread` a rule missing from `rules_for`, or a state that belongs outside it?

The question comes from the register. `engine/program_scope.py` can emit nine rule ids;
`rules_for("amazonvrp")` names eight. The register has to inherit an answer before it is
designed, because a register that lists an id as a rule and one that lists it as a state
fail differently, and the check's codes follow from that.

## What the code says

- `classify_address(host, addresses, prefixes)` (`engine/program_scope.py:258`) refuses with
  `aws_ip_space_unread` when `prefixes is None`, before it looks at a single address. The
  detail it records: "the AWS ranges could not be read, so no host could be checked against
  the AWS IP space".
- Its sibling refusal in the same function, `aws_ip_space`, is the policy's exclusion
  applied to an address that is inside the space.
- Both quote the same sentence, `SENTENCE_AWS_SPACE`, and that sentence is the policy's.
- `rules_for` is the list a reader uses to know which exclusions a program's policy states.
  "The ranges could not be read" is not an exclusion the policy states; it is this app's
  refusal to proceed when one of the policy's exclusions cannot be evaluated.
- Nothing in the run reaches this state by accident: `app.py` refuses a run whose ranges
  could not be read (`aws_ranges_unread`), and `engine/inventory_child.py` refuses a job
  that carries no prefixes (`aws_ranges_absent`). `aws_ip_space_unread` is the per-host
  record of the same fact, emitted where the addresses would have been checked.

## The classification

**It is a rule state, not a host rule, and its absence from `rules_for` is deliberate.**

It is the `cannot_determine` shape applied to a rule: `aws_ip_space` could not be
evaluated, and the run says so per host rather than treating an unread list as an empty
one. Naming it in `rules_for` would put "we could not read the ranges" into a list of
things a program's policy excludes, and a reader checking that list against the policy
would find no such sentence - which is the overreach the three-gates wording in
`engine/inventory.py` was written to prevent, one level down.

## What the register inherits

Every emitted id gets a row with a `kind`:

| kind | must be in `rules_for` | what it is |
|---|---|---|
| `policy_rule` | yes | an exclusion the program's policy states, in its own words |
| `app_addition` | yes | an exclusion Arsenal added for a class the policy stated, not in the policy's words |
| `rule_state` | no, and it must name the `parent_rule` it is a state of, which must be in `rules_for` | a rule that could not be evaluated, recorded per host |

So the check fails on three different things, each named:

- an emitted id with no row: `scope_rule_without_registered_sentence`;
- a row whose kind and presence disagree: `rule_registered_as_rule_but_absent_from_rules_for`,
  or `rule_state_registered_as_rule`;
- a state whose parent is not a rule: `rule_state_without_parent_rule`.

The first is the case this fixture encodes. The other two exist because a register that can
only catch absences is a list of exemptions the day someone writes a row to make it green.

## What would change the answer

If a program's policy ever states that it does not accept reports when it cannot tell you
whether an address is its own - that is, if not-reading becomes an exclusion the policy
states - then this id is a `policy_rule` for that program and `rules_for` grows a row. Until
then it is a state, and the register says which it is rather than leaving it to the reader.

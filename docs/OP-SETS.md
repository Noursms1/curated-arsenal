# Operation sets

Which tools a key may run.

<!-- BEGIN generated: op sets -->

## Sets

| set | tools | named one by one |
| --- | --- | --- |
| `legacy_full_ops` | 175 | yes |
| `owner-hunt` | 5 | yes |

## Which key is on which set

| key | set | tools it may run | review by | state |
| --- | --- | --- | --- | --- |
| `nour-laptop` | `legacy_full_ops` | 175 | 2027-01-25 | active |
| `nour-phone` | `legacy_full_ops` | 175 | 2027-01-25 | active |
| `verify-deploy` | **none** | 0 | - | revoked |
| `live-check` | **none** | 0 | - | revoked |
| `live-ui` | **none** | 0 | - | revoked |
| `live-stage2` | **none** | 0 | - | revoked |
| `live-audit` | **none** | 0 | - | revoked |
| `live-report` | **none** | 0 | - | revoked |
| `live-ux` | **none** | 0 | - | revoked |
| `arsenal-own-hunt` | **none** | 0 | - | active |

## What narrows a set, and by when

- `legacy_full_ops`: review by **2027-01-25**. narrowed from the usage record: a tool a key has not run is removed at the review, and a tool it has run keeps its place only with a reason
- `owner-hunt`: review by **2027-01-25**. reviewed against the run log at the review date; a tool with no run and no reason leaves the set

A set with no review date is a set nobody has agreed to look at again, and a full set with no review date is the status quo wearing a list.

## What a key with no set may run

Nothing. The refusal is `ops_not_assigned` and it names the key, so an unassigned key is a refusal a person can act on rather than a run that happens to fail. A key on a set that does not name the tool it asked for is refused as `ops_not_allowed`, naming the set and the tool.

The registry holds 175 tools, and `owner-all` names 175 of them.

<!-- END generated: op sets -->






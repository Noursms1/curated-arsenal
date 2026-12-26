# Operation sets

Which tools a key may run.

<!-- BEGIN generated: op sets -->

## Sets

| set | tools | named one by one |
| --- | --- | --- |
| `owner-all` | 175 | yes |

## Which key is on which set

| key | set | tools it may run | state |
| --- | --- | --- | --- |
| `nour-laptop` | `owner-all` | 175 | active |
| `nour-phone` | `owner-all` | 175 | active |
| `verify-deploy` | **none** | 0 | revoked |
| `live-check` | **none** | 0 | revoked |
| `live-ui` | **none** | 0 | revoked |
| `live-stage2` | **none** | 0 | revoked |
| `live-audit` | **none** | 0 | revoked |
| `live-report` | **none** | 0 | revoked |
| `live-ux` | **none** | 0 | revoked |
| `arsenal-own-hunt` | **none** | 0 | active |

## What a key with no set may run

Nothing. The refusal is `ops_not_assigned` and it names the key, so an unassigned key is a refusal a person can act on rather than a run that happens to fail. A key on a set that does not name the tool it asked for is refused as `ops_not_allowed`, naming the set and the tool.

The registry holds 175 tools, and `owner-all` names 175 of them.

<!-- END generated: op sets -->

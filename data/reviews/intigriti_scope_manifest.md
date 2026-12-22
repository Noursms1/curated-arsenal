# Intigriti Scope Manifest

Reads a saved Intigriti program record and writes the inventory a run is planned against.

Every asset with its type, tier and reachability, the rules of engagement as fields, the gaps a run must respect, and the API's own limits.


- **Group:** `web_surface`
- **Verified:** works - ran against a saved program record and printed the inventory
- **Checked:** 2026-12-22 by `scripts/verify_tools.py` against a sample record shaped from the live API
- **Example:** `python intigriti_scope_manifest.py program.json --username noursms --target https://api.example.com/v1`
- **Merge state:** canonical

## Why it exists

Intigriti publishes a program's rules as fields, not as prose: a domain list with a type and a tier per row, and a rules-of-engagement object carrying the rate, the header, the user agent and safe harbour. That is better than a policy somebody has to read, and it is only better if something reads it. Before this tool the app asked for a program handle and the scope behind a run was whatever had been typed in.

A scope that comes from the platform is a scope whose version ids can be quoted. The output carries the domains version id and the rules version id, so an inventory can be tied to the record it came from instead of to the day it was printed.

## What it was checked against

Two sources, and neither of them is a summary:

- **The live researcher API**, on 2026-12-22, with the researcher's own token: 237 programs listed, twenty read in detail, 372 domain rows and their types and tiers counted. That is where the published and the live vocabularies disagree, and the tool reads the value rather than the id because of it.
- **A sample record built from that reading**, in `scripts/verify_tools.py`, whose assets are `.test` names so nothing resolves and nothing is contacted.

## What it reports, and what a gap means

A gap is a difference between the program's own record and what a run can do, and it is named rather than smoothed over:

- a rate that is `null` is a program that states none, which is not a rate of zero and not a permission;
- a rate of `0` is not a permission to send anything;
- a header or user agent that names `{Username}` cannot be formed without the researcher's username, and the placeholder is never sent as a literal value;
- an asset whose tier is `Out Of Scope` is excluded from every scope decision;
- an asset of a type this repository cannot reach by host - Android, iOS, Device, Other - is counted and named, because a scan of one needs the package or the device.

## Limits

Declared, because each one decides what the output can be used for:

- **Zero network requests.** It reads a saved record, so a stale file is a stale inventory, and the version ids in the output are what say so.
- **A prose exclusion is not read.** An asset is out of scope here when its tier says so; a sentence in the rules description that excludes something is carried as text for a person to read, never parsed into a decision.
- **The researcher API is beta and partial.** It has no submission endpoint, no identity endpoint, no severity scale and no vulnerability-type list; a program in the overview is not necessarily readable in detail (five of twenty sampled answered 403); and the tier table it sends carries Tier 4 and Tier 5, which the published table does not list. The output lists each of these under `limits` rather than pretending the inventory is complete.
- **No out-of-scope structure beyond the tier.** Intigriti keeps the rest in prose, and so does this.

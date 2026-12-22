# Bugcrowd Scope Manifest

Reads a saved Bugcrowd engagement, its scope and its brief and writes the inventory a run is planned against.

Every in-scope target with its type and reachability, the out-of-scope rows with their reasons, the engagement's own VRT exclusions, the brief as structured facts plus its text, the automation rule and rate the brief states, and the API's own limits.

- **Group:** `web_surface`
- **Verified:** works - ran against a sample engagement, scope and brief shaped from the Hacker API reference and printed the inventory
- **Checked:** 2026-12-22 by `scripts/verify_tools.py` against samples built from the documented response schemas
- **Example:** `python bugcrowd_scope_manifest.py engagement.json --scope scope.json --brief brief.json --handle nour --target https://api.example.test/v1`
- **Merge state:** canonical

## Why it exists

Bugcrowd publishes a scope as data and a brief as prose. The scope object carries every in-scope target with an id, a type and a value, the out-of-scope rows with the reason each was excluded, and `vrt_exclusions`: the vulnerability classes the engagement does not want, as structured entries. The brief carries the rest as markdown, with safe harbour, collaboration, disclosure and the reward range as fields beside it.

Before this tool the app asked for a handle and the scope behind a run was whatever had been typed in. A scope that comes from the platform is a scope whose versions can be quoted: the scope's `last_updated_at` and the brief's `version_id` are in the output, so an inventory can be tied to the record it came from rather than to the day it was printed.

## What it was checked against

Two sources, neither of them a summary:

- **The Hacker API reference**, read on 2026-12-22: the scope response schema (in_scope, out_of_scope, vrt_exclusions, vrt_version), the brief schema, and the documented error codes. The samples in `scripts/verify_tools.py` are shaped from those schemas, and every asset is a `.test` name so nothing resolves and nothing is contacted.
- **The taxonomy the scope points at.** `vrt_version` on the scope is compared with the copy this build carries (v1.19.1); a scope on a different version says so instead of pretending the ids match.

## What it reports, and what a gap means

A gap is a difference between what the engagement published and what a run can honour, named rather than smoothed over:

- a brief that states no numeric rate is a gap, because Bugcrowd's platform terms state none either: the run then uses this repository's own rate and records it as its own;
- a brief that carries no automation prohibition this build's phrase list recognises is a gap, and the platform's sentence applies instead: automation is not forbidden, and it must stop the moment the target shows strain;
- a brief that *does* forbid automated tools is a gap of a different kind: the brief supersedes the platform terms, so the run is refused;
- a target returned as `REDACTED` is a paused engagement, and the names are in the web UI only;
- an out-of-scope row is listed with its reason, because testing is only on the listed systems;
- a target type this repository cannot reach by host - an Android package, a hardware target, an "other" row - is counted and named, because a hostname scan of a package is a scan of nothing.

## Limits

Declared, because each one decides what the output can be used for:

- **Zero network requests.** It reads saved records, so a stale file is a stale inventory, and the versions in the output are what say so.
- **A prose exclusion is not read.** An asset is out of scope here when the scope object says so; a sentence in the brief that excludes something is carried as text for a person.
- **The target type enum is not published.** The scope carries a type per target and the reference does not list its values, so a target is matched on its value and the type is carried for the reader.
- **The brief's automation rule is read narrowly.** A named phrase list, with the sentence quoted; a prohibition worded another way is a gap, not a permission.
- **No handle from the API.** There is no identity endpoint, so a brief that names the researcher's handle cannot be rendered here without one the caller supplies.

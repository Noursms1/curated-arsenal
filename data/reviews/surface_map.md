# Surface Map

Maps what each path on a host does when nobody is signed in.

- **Group:** `web_surface`
- **Output class:** `authorization_two_account` - a lead, not a proof. A path that answers with data
  and identifier fields to nobody signed in is the missing-authorization class; the two-account
  control is what proves it, and this tool cannot run that control.
- **Verified:** needs_network - ran against api.kartaview.org, 36 paths, 109 requests, with a control path that answered 404
- **Checked:** 2026-12-21 against a live program asset named in `cases/surface-map-kartaview.json`
- **Example:** `python surface_map.py --host https://api.example.org --paths paths.txt --write`
- **Merge state:** canonical

## What it was checked against

A live host whose own bundle supplied the paths, with a control path on the same
host and a sibling real path so a refusal can be read as routing rather than as the
front door. The rows, the control and the budget are in
`cases/surface-map-kartaview.json`.

## Declared limits

Read-only: GET, HEAD and OPTIONS only. A state-changing method is never sent,
whatever a path advertises - `OPTIONS` names the write methods and the row records
them as advertised and unexercised. Values never leave the response: the shape
carries field names, types, nesting and counts, and a test feeds it a body full of
values and asserts none of them appears in the output. The first rate-limit signal
stops the whole host, and every later path is recorded as not tested.

## Where it can mislead

A 200 on a shell is not data, and the row says which it is rather than ranking the
status alone. An error body is not a record set: the first version counted a 401
carrying a JSON error as one record, and a test now holds that shut.

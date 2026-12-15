# Engagement scopes

One JSON file per HackerOne program, named `<program-handle>.json`. A scan is
only allowed against a target that matches an entry in the file for the
program the caller named.

This directory ships empty: nothing is authorised until a scope is stored,
either by `POST /api/engagements` or by `POST /api/engagements/<program>/sync`
with a HackerOne API token configured.

`example-program.json.example` shows the format. Copy it, rename it to the
real handle, and replace the assets with the program's own in-scope list.

Set `ARSENAL_ENGAGEMENTS_DIR` to point somewhere else, which is required on a
read-only filesystem such as a serverless function.

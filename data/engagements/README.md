# Engagement scopes

Optional, one committed JSON file per HackerOne program, named
`<program-handle>.json`.

A scan always names a program. If a file exists for that program, the target
must match one of its entries and the run is recorded as `verified`. If no file
exists, the caller declares the in-scope entry it is scanning under and the run
is recorded as `attested`, which is a record of the claim rather than a check
against the program's published policy. Add a file for any program you want
hard-enforced.

A program's scope is public information, so these files live in the repository
and the deployment needs no writable store. The server only reads them: adding
or changing a scope is a commit.

Write one with the sync script, which reads a HackerOne token from your shell:

```bash
export HACKERONE_API_USERNAME=<HackerOne username, or organization token identifier>
export HACKERONE_API_TOKEN=<token value>
python scripts/sync_scope.py example-program
git add data/engagements/example-program.json && git commit
```

Or copy `example-program.json.example`, rename it to the real handle and
replace the assets with the program's own in-scope list.

Entry types: `exact` (`api.example.com`, that host only), `wildcard`
(`*.example.com`, at least one extra label, apex excluded) and `cidr`
(`198.51.100.0/24`). `out_of_scope` entries always win.

The directory ships with no program files, so every scan starts on the attested
path until you add one.

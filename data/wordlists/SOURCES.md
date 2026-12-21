# Wordlists

Two lists, each vendored because a tool in `data/scripts/` reads it and nothing else
supplies one. Every number below was measured from the file in this directory, not
copied from upstream.

A list with no consumer is a file, not a capability, so each entry names the tool that
reads it and what that tool can do with the list that it cannot do without it.

## raft-medium-directories.txt

- Upstream: `danielmiessler/SecLists`, path `Discovery/Web-Content/raft-medium-directories.txt`
- Pinned commit: `3075205c4515516f99ce22eddb2271a2ff4dd609` (2026-12-21)
- Licence: MIT, Copyright (c) 2018 Daniel Miessler. Full text in `LICENSE-SecLists.txt`
- Bytes: 250427
- Lines: 29999
- SHA-256: `a9626959f818d9e198259665c5a88053b7b061c538f46da215d172bcba305fe9`
- Consumer: `data/scripts/rest_api_fuzzer_endpoint_discovery_metho.py`, which reads it as
  the default for `-w/--wordlist`.
- What it adds: the tool's own self-test carried three names (`public`, `admin`,
  `nonexistent`). With this list it asks a host about 30k paths it was never linked to,
  which is the difference between checking a documented API and discovering an
  undocumented one.

## jwt.secrets.list

- Upstream: `wallarm/jwt-secrets`, path `jwt.secrets.list`
- Pinned commit: `99e2360ba3357d5d2ddac1f054f003945e82b9bc` (2025-03-12)
- Licence: MIT. Full text in `LICENSE-jwt-secrets.txt`
- Bytes: 1231757
- Lines: 103979
- SHA-256: `d9aaae732134c7603189e7f4745ab806efaa12863c9da1c6523fe7d1424306c0`
- Consumer: `data/scripts/jwt_forge.py`, which reads it as the default for `--wordlist`
  and passes it to `brute_force_secret`.
- What it adds: without a list, `jwt_forge` can only re-sign a token with a secret the
  operator already knows. With it, a token in hand can be tested against 103,979 known
  default secrets, which is the difference between forging and attacking.

## Not vendored, and why

- `projectdiscovery/nuclei-templates` (MIT): about 807 MB. It is a dependency of
  `nuclei_scan`, not a file that belongs in this repository. The tool reports
  `not_checked` when no template set is present rather than calling a host clean, and
  that is the correct answer for a dependency of this size. Pin the version and record
  how it is obtained wherever it is installed.
- `fuzzdb-project/fuzzdb`: GitHub's licence API reports `license: null` and the last push
  was 2023-11-10, so it cannot be recorded with a licence it does not have.
- `swisskyrepo/PayloadsAllTheThings` (MIT, current): no tool on this account takes a
  payload set as input, so it would be a file rather than a capability.

## Refreshing

The upstream commits above are pins, not branches. SecLists moves daily by bot, so
re-vendoring means choosing a new commit deliberately, re-measuring bytes, lines and
SHA-256, and updating this file in the same change. The test
`tests/test_wordlists.py` fails if a file and this record disagree.

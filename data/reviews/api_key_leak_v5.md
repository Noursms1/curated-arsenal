# Api Key Leak V5

Scans for hardcoded API key patterns, with a GitHub code-search mode. It needs an API key and needs network access. Unmeasured: the negative control fires, so a clean run is not evidence. Verified: starts and runs against a local target.

- **Group:** `api_security`
- **Verified:** unmeasured - the negative control fires, so a clean run means nothing
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python api_key_leak_v5.py --self-test`
- **Merge state:** canonical

## Why it is unmeasured

Measured on 2026-12-20 against two fixtures, both with the environment stripped
(`env -i`), because the tool also scans `os.environ` and would otherwise report
values that did not come from the target.

- **Positive fixture** (`.env` with `AWS_ACCESS_KEY_ID`, `config.py` with a Google
  key, `deploy.yml` with a Slack token, `notes.txt` with a generic secret):
  complete. All four pattern families fired and every value was masked. Two
  findings per secret where the specific and generic patterns both matched.
- **Negative fixture** (`data.json` with a sha256 digest, `ids.csv` with a hex id,
  `log.txt` with `runId=`): **two false positives.** The sha256 digest and the run
  id were both reported as keys, because the first pattern is
  `[A-Za-z0-9]{20,}`, which matches any alphanumeric string of twenty characters
  or more.

A tool that fires on a digest cannot be said to work: a clean result from it is
not evidence that a target holds no key. The status stays `unmeasured` until the
repair is measured by the same two fixtures.

Its own timing: 0.5s per file, so a tree larger than about 120 files is scanned
only in part inside the 60s tool timeout.

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.

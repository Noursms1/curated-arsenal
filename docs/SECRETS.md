# Secrets: shape, score, validation, and never using the value

`engine/secrets.py` finds credential-shaped values in files. Three parts, in this order:

1. **Shape** - a provider prefix is a strong signal: `AKIA`/`ASIA` (AWS), `ghp_`/`gho_` (GitHub),
   `xox?-` (Slack), `sk_live_`/`sk_test_` (Stripe), `AIza` (Google), a PEM private-key header, a
   three-part JWT.
2. **Entropy** - what has no known shape gets a Shannon-entropy score over the candidate value. A
   `name = value` assignment whose name says "secret/token/key/password" is reported only when the
   value looks like a value: no brackets, no call, no URL, at least 90% of its characters from the
   credential alphabet. Without that filter the scan reports `token_url = url_for(...)` as a secret,
   and a report full of those is a report nobody reads.
3. **Validation** - `not_validated` by default, with the reason. Validating a key means one harmless
   identity request that cannot spend, modify or escalate; a key with no provider shape has no such
   check and stays `not_validated`, which is a recorded state and not a negative.

Every hit records the path, the line, the shape, the entropy, the validation state and a **redacted**
value. The value itself never leaves the module: a report that carries the secret is a second leak.

## What it found in this repo

Run over `data/scripts`, `engine`, `scripts`, `config`, `tests` and `app.py`: **42 hits, every one a
fixture or a pattern string**. The AWS matches are the literal `AKIA1234567890ABCDEF` in a self-test
and `AKIAIOSFODNN7CONTROL` in the control server; the Slack match is `xoxb-0123456789-abcdefghij` in
a test fixture; the `YourApiKeyToken` placeholder in `integer_overflow_v62.py` is Etherscan's own
documentation string. **No live credential is in the working tree.**

That 42 was six directories rather than the tracked tree. The gate below measures the tree, and the
number it found there is larger for that reason, not because the tree got worse.

## The gate: every tracked file, every run

`.github/workflows/ci.yml` named a job "no committed secrets" and ran one case-sensitive `grep`
over five extensions, with a pattern that stopped at a quotation mark. On the cases it let through -
a quoted `api_key = "..."` in a `.py`, a quoted `PASSWORD = "..."`, a `ghp_...` in a `.sh`, a PEM
header in a `.txt`, an `sk_live_...` in a `.md` - this module found every one. The detector was
never the gap: nothing called it on this repository's own tree.

`scripts/committed_secrets.py` is that caller, and the job now runs `--check`. Measured at
`edd18e8` over the tracked tree: **1,309 tracked files, 1,301 scanned, 8 binary and named rather
than skipped silently, 134 hits**. The commit that carries the gate adds three files - the gate, its
test and the baseline - and no hit, so the measurement in the file reads 1,312 tracked and 1,304
scanned with the same 134 hits.

Every hit is named in `cases/committed-secrets-baseline.json` by path, detector, shape, a
16-character fingerprint of the value and the number of copies, never by line: a line number moves
when a line is added above it. The precision layer's verdict is recorded for each, and the two
verdicts are kept apart, entry by entry, because the same value can sit in a value in one file and in
prose in another:

| what the precision layer said | hits |
| --- | --- |
| accepted | 51 |
| refused | 83 |
| total | 134 |

An accepted hit cannot enter the baseline without a written reason; a refused one carries the
layer's own. A hit that appears fails the gate, and so does an entry that is gone or whose count
changed, because the
file is a measurement and a measurement that is not re-taken is a claim about a tree that no longer
exists. A tracked `.env` or `.env.*` fails by name whatever it holds; only `.env.example` and
`.env.sample` may be tracked.

The gate prints the path, the line, the shape and the redacted value. The raw value never leaves the
module, and `engine.secrets.fingerprint` exists so a baseline can name a hit without holding one:
sixteen hex characters of SHA-256, which match across two runs and do not lead back to a credential.

## What the detector may claim, and what it may not

The capability statement is one approved sentence, kept verbatim in
`docs/SECRET-PRECISION-BASELINE.md` and repeated here so the product never states more than was
measured:

> Blackbox Secret Detection now rejects all previously identified false positives across the tested
> corpus while preserving recognition of validated provider-specific credential patterns. Recall
> remains unmeasured due to the absence of live credentials in the evaluation corpus.

Three claims stay apart, and no wording may merge them: **precision on the tested corpus is
measured** (the case file carries both populations and a reason for every refusal), **recall is
unknown** (the corpus holds no live credential, so nothing was there to find), and **production
secret detection is unproven** (no deployment, no real secret, no provider validation). The frozen
baseline, its commit and the rule that nothing moves without a new measured number are in
`docs/SECRET-PRECISION-BASELINE.md`.

## The other side: what it accepts

Refusing every word that means a credential is easy and useless, so the accept side is measured
separately in `cases/secret-positive-cases.json`, generated by `scripts/secret_positive_cases.py`.
Six categories - provider prefixes, generic API keys, private-key structures, assignment forms,
multiline values, obfuscated or interpolated values - each carrying positives that must be detected
and negatives that must not, with the two errors counted apart rather than as one score. The fixtures
are synthetic and written by the same hand as the rules, so **a miss there measures the parser, not
the world**: one real credential in a real corpus would settle it, and this repository has none.

## What it does not do yet

This repository's own tree is now one caller of the module; three surfaces that matter more are
still not wired: JS bundles, the GitHub org (history, not only the current tree), and provider
validation. Each is another caller of this module rather than a change to it.

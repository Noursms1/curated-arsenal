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

## What it does not do yet

The surfaces that matter most are not wired: JS bundles, the GitHub org (history, not only the
current tree), and provider validation. Each is a caller of this module rather than a change to it.

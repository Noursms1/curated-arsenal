---
name: evidence-key
question: what a verdict pins when the evidence bytes are encrypted under a key the deployment does not hold
answered_by: engine
---

# What a verdict pins when the key is gone

## The question

Evidence is stored encrypted under `ARSENAL_EVIDENCE_KEY`. A verdict pins an
evidence-set hash that names the plaintext ids. What does that pin mean on a
deployment that does not hold the key?

## The answer

The pin still means exactly one thing: these are the bytes that were judged,
identified by the sha256 of their plaintext. It does not mean the bytes can be
produced on this deployment.

- `Store.put` refuses to write without a key, so a store never contains
  plaintext and never contains bytes written under no key.
- `Store.get` raises `NoKey` when the key is absent, and raises `EvidenceError`
  when the ciphertext does not open or opens to different bytes than the id
  names. It never returns something else and calls it the evidence.
- The record still carries `retention_until` and its state, so a reader can tell
  "held and readable" from "held and not readable here" from "deleted, reason".

So a deployment without the key can verify what a verdict judged, and cannot
produce it. That difference must be visible: a surface that shows an evidence id
must not imply the bytes are available unless `Store.get` returns them. The key
belongs to the deployment that stores evidence, and losing it loses the bytes -
which is why the retention rule, not the key, is what ends them.

## What this does not answer

It does not decide where the key lives (environment, KMS, or a sealed file), and
it does not make an evidence id a substitute for the bytes. Both are deployment
decisions.

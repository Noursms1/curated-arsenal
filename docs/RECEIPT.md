# The receipt, and its three states

A receipt is what a customer gets back when files change hands. For the pilot that transfer
is person to person, after the case is accepted and the right to hand the files over is
confirmed in writing. The receipt is generated from the bytes, not typed:

```bash
python scripts/pack_receipt.py --case-id case_ab12cd34ef56 \
    --received-at 2026-12-22T14:05:00Z \
    --authorisation-claim "client engagement letter dated 2026-12-01" \
    --quoted northwind-tickets.apk=037a18fb17b3c95b4c187960178a46289a8575f7d8153aa452ee0ebb04814fb2 \
    --out /tmp/case_ab12cd34ef56 \
    /path/to/received/files
```

It writes `receipt.json` and `receipt.md`, and prints the manifest hash. It opens no file
beyond reading its bytes: nothing is unzipped, parsed or run.

## The three states, and the one that is not a state

| state | what it says |
| --- | --- |
| `received` | These bytes arrived at this time, and these are their hashes. Nothing else. A receipt is issued in this state and only in this state. |
| `accepted_for_review` | A person decided the files are complete and processable and that the terms are met. It carries who decided it, when, and their note. |
| not a state | Whether a specific item inside a pack is true. That is a later judgement about items, and a receipt that pre-judged it would be the first untrue thing in the case. The word is not used on a receipt at all, and `tests/test_receipt.py` asserts its absence. |

`engine/receipt.py` holds the two real states, refuses any other, and refuses an acceptance
with no person's name on it. `scripts/pack_receipt.py --accept <name>` records the decision
after the `received` receipt is written, so a refusal to accept never loses the record of
what arrived.

## What the receipt carries

- the case id;
- each file's name **as the customer sent it**, its size and its SHA-256;
- the time the files were received;
- a manifest hash over the whole package: the SHA-256 of the sorted list of every file's
  hash, size and name. It is order-independent on purpose, so two people listing the same
  files in a different order get the same number;
- the authorisation basis, tagged `client_attested`, with `checked: false`;
- the result of comparing the hashes the customer quoted with the bytes that arrived.

## The two rules that ride with the states

**Authorisation is attested, never established.** The receipt records what the customer says
their right to hand the files over rests on. Nothing in the receipt or the script checks it,
and the rendered receipt says "not checked" in as many words.

**A quoted hash that does not match is `cannot_determine` at intake.** If the customer quoted
a hash for a file and the bytes that arrived hash to something else - or the customer named a
file that never arrived - the case is `cannot_determine` before any pack work starts, the
receipt says which file and both values, the script exits non-zero, and `accept()` refuses the
case. Accepting it would bury the difference under a later state, which is exactly the defect
a receipt exists to prevent.

## What a receipt does not say

It does not say the evidence is true, that the build is the vendor's published build, or that
any claim in it will hold. A hash proves a file did not change after Arsenal received it;
that is the whole of what it proves.

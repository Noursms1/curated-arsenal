# Traps: a measurement instrument, not a lure

A static scan says a check fired. It does not say a path exists: whether the service
fetched the URL it was given, whether the verifier ran before the effect, whether a
lower-privileged caller could claim a job from another tenant. Those are questions
about a sequence, and a sequence needs an instrument inside it.

A trap is that instrument. It is an element planted in an environment we own - a
container, a testnet, a scope we are authorised in - that a path has to touch if it
exists. What the trap produces is not a finding. It is a **trace**: which step
touched it, who was driving, in what order, and what happened after.

This document is the contract of the layer in this repository. The trap host itself
is not here: it runs in the analysis companion or an execution environment, and
Arsenal neither hosts a lure nor holds the key a canary value is derived from.

## The four kinds, and what each one can see

| kind | what is planted | the hypotheses it can serve | what it cannot say |
| --- | --- | --- | --- |
| `canary` | a key, a bearer token, a cookie, a URL, an address, a DNS name - one use each | secret leakage, server-side fetch of a supplied address, credential reuse, a value appearing where it should not | that the value was valid in any real system |
| `decoy_contract` | a contract on a testnet, or a payment or order object in a service we wrote | ownership and authorisation bypass, signature and replay, business-logic abuse | anything about the real chain, and anything outside the testnet |
| `fake_verifier` | a checker that records and then accepts or refuses, by design | whether the endpoint verifies at all, and whether it verifies before or after the effect | the quality of the real verifier |
| `enticing_queue` | an ordered queue with marked items and a visible ownership order | tenant isolation, object-id authorisation, priority and mass assignment | anything without a control run, because a lure changes behaviour |

A canary is a **passive marker**: it records a touch. The other three are **lures**:
they attract a path. The difference is the whole environment rule below.

## The gate

Every record passes `engine/trap_policy.py::check` before it is stored, and every
refusal is a code:

| code | when |
| --- | --- |
| `environment_not_allowed` | the environment is not a local container, a testnet or an authorised scope |
| `kind_not_allowed` | the kind is not one of the four |
| `hypothesis_missing` | no hypothesis, or one with a blank field |
| `approval_missing` / `approver_not_a_person` | no person approved it, or the approver is an agent, a run or the system |
| `no_expiry` | no usable expiry, or one that is not after the planting time |
| `no_kill_switch` | the record names no kill switch |
| `control_missing` | no control run to compare against |
| `rate_cap_missing` | no event cap or rate cap |
| `canary_not_single_use` | a canary value that is not single use, or carries no fingerprint |
| `real_value_in_decoy` | the decoy declares no synthetic value, or names a mainnet, a live rail or a real wallet |
| `dataset_not_synthetic` | the dataset is not declared generated |
| `lure_not_allowed_in_authorized_scope` | an active lure on a scope that is not ours |

What a passing record is worth, stated because the difference decides how far it can
be trusted: the gate reads what the record says about itself. It does not read the
chain, the dataset or the value. A record that declares a testnet and names a
testnet id passes whether or not anyone checked that id, so the value proof is a
declaration that is recorded and shown beside the trap. The mainnet list in
`trap_policy.py` is a list, not a chain reader, and a network missing from it is a
gap in the list rather than a pass.

## The trace

`engine/trap_trace.py` writes one JSON object per line: an envelope first, then
events. Four rules hold the format:

- **order is the host's clock.** An event is ordered by a monotonic host reading.
  A clock inside the environment is a clock the thing under test can set. An event
  with only a wall clock is kept and listed as unanchored.
- **the chain is what makes it tamper-evident.** Each event carries the hash of the
  event before it. `verify` names the first broken event and says which breakage it
  is: a hash mismatch, a sequence gap, or a link that points nowhere.
- **a value is recorded as a fingerprint.** An HMAC under a key held elsewhere is
  enough to match a value later and useless to anyone holding only the record. A
  digest of a secret is a verifier, and the record does not carry one.
- **an unattributed touch never upgrades.** `outcome` answers whether a trace may be
  carried forward, and four things stop it: a broken chain, no touch, an unattributed
  touch, and no recorded effect. The answer is the right to be worked on, not a
  finding.

## The life cycle

`engine/trap.py` keeps the register in the deployment's state store under its own
key. A trap is armed only through the gate; a single-use canary is burned by its
first touch, and a second touch is refused as a touch on a trap that is no longer
armed; a trap past its date is expired by `expire_due` and refuses a touch; and
disarming, including the kill switch, is a person's act with a reason, recorded with
the name.

A **halt** is the other act, and it is deliberately not a disarm. Disarming ends one
trap and is a person's decision. A halt stops planting and stops accepting touches,
at once, and the system may pull it with nobody present, because the switch that has
to work when nobody is at a keyboard cannot be one only a person can reach. A halt
changes nothing else: every trap keeps its state, every recorded event stays as it
was, and the halt itself is one appended event carrying the actor that pulled it and
its reason. Lifting a halt is a person's act, the same as planting at all.

The event cap is a count this module keeps. The rate is not: it is enforced where the
trap runs, because that is where the traffic is.

## What this build does not have

- **No trap host.** Nothing in this repository answers a canary or holds a decoy, so a
  halt stops the register and not a host: stopping the host is a disarm, and it is a
  person's act.
- **No trap type beyond the register.** The first kind to be built is a canary in the
  analysis lab, with a control run beside it; the other three wait for it.
- **No escalation path.** The states from a trace to a reproduced finding, an
  exclusion comparison and a proof pack are designed and not built, so a trace in
  this build stops at `upgradable` and nothing downstream reads it.
- **No proof-pack link.** A trace is not evidence for a pack until the path is
  reproduced by our own driver with no deception; that step does not exist yet.

## The boundary, in the code

- **Environment.** A trap exists in a container, a testnet or a scope we are
  authorised in. A passive marker may sit on an authorised scope; an active lure may
  not, because a lure changes what a real person meets.
- **Value.** A decoy declares a value worth nothing: a testnet, a fake processor, a
  token that cannot be transferred.
- **Data.** Datasets are generated. Nothing sampled from real users is planted.
- **Behaviour.** A trap records, answers with a canned response, closes a connection,
  and at most delays within a cap. It does not respond, scan back, block a third
  party or attribute a person.

A trap that fires is a lead. It is not evidence of a vulnerability, and no part of
this layer says it is.

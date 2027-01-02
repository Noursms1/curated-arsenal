---
name: trap-what-a-trap-may-hold
question: what may a trap hold and what does a touch on it prove
answered_by: engine
---

# What a trap may hold, and what a touch proves

## The question

A trap makes an exploitation path visible inside an environment we own, so the
record that plants one is the record that decides what may be planted. Two things
have to be answered in code rather than in a plan: what a record may carry before
it is armed, and what a touch on it is worth afterwards.

## The answer

**What it may carry.** A record passes `engine/trap_policy.py::check` or it is not
stored. The refusals are codes: an environment that is not a local container, a
testnet or an authorised scope; a kind that is not one of the four; no hypothesis
with its five fields; no person's approval; no expiry, kill switch, control run or
cap; a canary that is not single use; a decoy that declares no synthetic value or
names a mainnet, a live rail or a real wallet; a dataset that is not generated; and
an active lure on a scope that is not ours. A passive marker stays allowed on an
authorised scope, because the rule is about lures.

What the gate can see is the record and nothing else. It does not read the chain,
the dataset or the value, so a value proof is a declaration that is recorded and
shown beside the trap, and the mainnet list is a list rather than a chain reader.

**What a touch proves.** A touch proves something reached the trap. It does not
prove the target did it, and it does not prove a vulnerability. `engine/trap_trace.py`
records the touch with an actor, chains it to the event before it, and `outcome`
answers whether the trace may be carried forward: a broken chain, no touch, an
unattributed touch or no recorded effect each stop it, with the reason named. An
attributed trace with a recorded effect is `upgradable`, which is the right to be
worked on and not a finding. The path still has to be reproduced by our own driver
with no deception before anything is claimed.

**What stops it.** Disarming a trap is a person's act with a reason, because it ends a
trap. A halt is the other act: it stops planting and stops accepting touches at once, the
system may pull it with nobody present, and it changes no trap's state and no recorded
event - it is one appended event carrying the actor and the reason. Lifting a halt is a
person's act.

## Where it lives

`engine/trap_policy.py` is the gate, `engine/trap.py` is the register and the life
cycle, `engine/trap_trace.py` is the trace. The trap host is not in this repository:
it runs in the analysis companion or an execution environment, and Arsenal neither
hosts a lure nor holds the key a canary value is derived from. `docs/TRAPS.md`
carries the whole contract and names what is not built.

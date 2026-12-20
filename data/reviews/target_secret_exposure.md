# Target Secret Exposure

Finds credential-shaped values in what a target serves (its page, its own bundles) or publishes (a tree, a repository checkout), and only calls one a finding when the target itself served the bytes.

## What it does

Finds credential-shaped values in what a target serves (its page, its own bundles) or publishes (a tree, a repository checkout), and only calls one a finding when the target itself served the bytes. Reuses engine/secrets.py for shapes, entropy and redaction; never uses a discovered credential. Verified: self-test with a planted served value, a clean tree and a third-party source.

## Why it exists

The secrets family had four tools and only one of them, `hardcoded_keys`, was reachable from the
pipeline. `engine/secrets.py` held the shapes, the assignment rule, the entropy score and the
redaction, and nothing called it. This tool is its first consumer: it adds provenance - a value is
the target's only when the target served the bytes - and nothing else.

## What it cannot do

A value in a third-party script is reported apart, not claimed. It never uses
a discovered credential: no validation request is made from a redacted span, and every finding says
so. A tree with no served bytes produces file evidence and no wire pair, which is stated per finding.

## Control

`--self-test`: a page and a bundle served by a local server, one carrying a planted value
assembled at run time; a clean tree that reads its secrets from the environment; and a provenance
check that a value from another host is not the target's.

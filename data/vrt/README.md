# Bugcrowd's Vulnerability Rating Taxonomy, as this repository reads it

Two files, copied unmodified from the taxonomy's own repository at tag `v1.19.1`
(released 2026-07-08), Apache-2.0:

- `bugcrowd-vrt-1.19.1.json` - the taxonomy: 37 categories, 581 entries, 437 of
  them leaves. `sha256 de0ef852121210635be0f1571160d78253e51136fedd0cc92d5635804682a821`.
- `bugcrowd-vrt-1.19.1-deprecated-node-mapping.json` - the mapping from an id
  that was removed to the id that replaced it, keyed by the version the change
  landed in.

Source: <https://github.com/bugcrowd/vulnerability-rating-taxonomy>, published
for reading at <https://bugcrowd.com/vulnerability-rating-taxonomy>. The version
a given engagement uses is the `vrt_version` field on that engagement's scope,
which is what `engine/bugcrowd_vrt.py` compares this copy against.

Why a copy rather than a fetch: the tools that read it run with no network, and a
mapping that changes under a report is worse than a mapping that is dated. The
version, the release date and the hash are in `config/bugcrowd.json`, and
`tests/test_bugcrowd_native.py` fails when the file on disk stops matching them.

Two things about the data that a reader should know before trusting a lookup:

- a priority can sit on an entry that has children, not only on a leaf, so a
  lookup that reads leaves alone misses priorities that exist;
- 15 of the 113 deprecated mappings point at an id the current taxonomy does not
  carry either, including the literal `other`, so following a mapping is not the
  same as arriving somewhere.

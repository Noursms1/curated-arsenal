# Source Map Recover

Recovers a bundle's original sources from the source map it ships, after proving the map against itself: the mappings are decoded and re-encoded byte for byte, every mapping must land inside the source it names, and each written file is hashed against the map's own content.

- **Group:** `bundle_analysis`
- **Verified:** no network - reads the bundle and the map it names
- **Checked:** 2026-12-21 against the constructed pair in `tests/re_fixtures.py`
- **Example:** `python sourcemap_recover.py --bundle app.min.js --out recovered/`
- **Merge state:** canonical

## What it was checked against

A two-source map with one segment per generated line, and a second map that is
stale in the way real maps go stale: a mapping that points at line 8 of a
one-line source. The good map must round-trip, recover both sources, and write
files whose sha256 equals the hash of the `sourcesContent` entry. The stale map
must be refused as `map_inconsistent`, and the test asserts the class rather than
a non-zero exit, because a refusal for the wrong reason is not the check.

## Declared limits

Version 3 maps only. No fetch: a map the bundle names but that is not on disk is
`no_source_map`, and a map without `sourcesContent` is `sources_absent`, because
the text is not in the file that was given. Generated lines with no mapping are
counted and reported, so a recovery is a floor with its size stated.

## Where it can mislead

A map that is internally consistent can still describe a build the site no longer
serves: the check proves the map agrees with its own sources, not that the bundle
and the map were deployed together. When the recovered source and the bundle
disagree about a path, the bundle is what runs and the map is what was intended.

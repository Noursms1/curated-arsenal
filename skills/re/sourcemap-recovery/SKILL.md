---
name: sourcemap-recovery
capability: Recover a bundle's original sources from the map it ships, and prove the map is not stale
tool: sourcemap_recover
order: 2
proves: a VLQ round-trip that reproduces the map, and a hash match against the map's own content
why: Run before any deobfuscation. When a site ships its map, the map is the build's own record of the source, which is stronger evidence than anything recovered from minified output - and it costs one file read.
---

# Source map recovery

## What it answers

The original file names, line numbers and - when the map carries `sourcesContent` -
the original text behind a minified bundle. That is the ground truth every later
claim about the bundle can be checked against: a path found in the recovered source
is a path the build had, not a string that survived minification.

It also answers whether the map can be trusted at all. A stale map looks exactly
like a fresh one until something checks it, and a map that points past the end of
the source it names was written against a different version of that source.

## Preconditions

- The bundle file on disk, and either the map on disk beside it or an explicit
  path. The tool never fetches the map, even when the bundle names one that is
  missing: that is a request, and a request belongs to a scoped run.
- The map is version 3. Other versions are refused rather than half-read.

## Commands

```sh
python data/scripts/sourcemap_recover.py --bundle SAMPLE --json
python data/scripts/sourcemap_recover.py --bundle app.min.js --map app.min.js.map --out recovered/
```

## The proving step

Three checks that fail independently:

1. **Round-trip.** The mappings are decoded and re-encoded, and the result must be
   the exact string the map carried. A decoder that drops or shifts one segment
   fails here, which is the only way to know the decoder read the map rather than
   approximately read it.
2. **Every mapping lands inside its source.** A mapping that points past the end of
   the source it names is a stale map, and stale is refused.
3. **Every written file hashes to the map's own content.** With `--out`, each
   recovered file's sha256 is compared with the sha256 of its `sourcesContent`
   entry, so the split cannot cross a file boundary silently.

The recovered source then becomes the control for `bundle-endpoints`: a path in it
that the bundle does not report is a gap in the extractor, not a missing feature.

## The worked example

fixture: `re_fixtures.source_map()` - two sources, a mapping with one segment per generated line, and `re_fixtures.corrupted_source_map()` for the stale case
command: `python data/scripts/sourcemap_recover.py --bundle SAMPLE --json`
check: `tests/test_sourcemap_recover.py::test_the_recovered_files_match_the_map_byte_for_byte`

## Refusal classes

- `not_a_local_file` - a URL, or a path that is not a readable file.
- `no_source_map` - the bundle names no map and none was given, or the map it names is not on disk.
- `map_unreadable` - the map is not JSON, or not a JSON object.
- `map_inconsistent` - the round-trip failed, the version is not 3, or a mapping points past the end of its source.
- `sources_absent` - the map names its sources and carries no `sourcesContent`; the text is not in the file that was given, and this tool does not fetch.

# Mobile Reachability

Answers what another app can actually deliver to a package, from the APK alone: the intersection of the deep links the manifest declares with the hosts and paths the app's own native configuration and JavaScript router can carry, plus the two one-sided sets that say why the rest cannot fire.

- **Group:** `apk_analysis`
- **Verified:** no network - reads one local file; nothing is installed or executed
- **Checked:** 2026-12-25 against the synthetic fixture in `tests/mobile_reachability_fixtures.py`, and against one real build with a compiled manifest
- **Example:** `python mobile_reachability.py app.apk --json`
- **Merge state:** canonical

## Rebuild, not a recovery

An earlier script of this name was written in a working tree that no longer exists and never reached this repository: it is not on `main`, not on any of the 30 branches, and not in any commit in the history. This tool is written from its documented behaviour, so any difference from that earlier script is unknown rather than denied.

## What it was checked against

The two APKs already in `tests/fixtures/apk_surface` are stubs with no deep-link carriers, so they prove nothing about this path. The fixture here is synthetic and says so in its own docstring, written at test time so nothing binary is committed.

The expected numbers are written into the test, counted by hand from the fixture, never derived from the tool's output:

| measure | value | why |
| --- | --- | --- |
| declared data entries | 6 | two on `.Main`, one each on `.Share`, `.Hidden`, `.Guarded`, `.NoHost` |
| declared (host, path) pairs | 5 | `.NoHost` carries a scheme and no host |
| hosts | 4 | a, b, c, d |
| native paths | 3 | `a/one`, `a/config-only`, `b/four` |
| carriers | 2 | `a/one` and `b/four`, in both places |
| manifest only | 3 | `a/two`, `c/five`, `d/six` |
| config only | 1 | `a/config-only` |
| JS extractor calls | 2 | `getStateFromPath` twice; `extractPathFromURL` is present and never called |
| reachable components | 3 | `.Main`, `.Share`, `.NoHost` (`.Hidden` is not exported, `.Guarded` is guarded) |

The fixture carries the edge cases rather than the happy path: a carrier in both places, a carrier in the manifest only, a carrier in the config only, a declared path on a hidden component, a declared path behind a permission, an exported component with no data entry, a data entry with no host, an extractor that is called and one that is present but never called.

A tool that reported only the intersection, or that counted an extractor's presence as a call, fails these assertions.

The fixture manifest is plain XML inside the archive. The reader accepts both plain XML and compiled AXML, so the test needs no Android SDK and no committed binary; the compiled path is exercised by the real-build smoke test below.

## What a reader receives

`results.counts` carries the totals. Three lists carry the finding, and every entry names its source so a claim traces back to bytes:

- `carriers` - each with `manifest_source` (the element path, such as `activity[.Main]/intent-filter[0]/data[1]/@path`) and `config_source` (the JSON key path, such as `hosts[a.example.com].paths[0]`);
- `manifest_only` - declared but not carried, so the path cannot fire from the native router;
- `config_only` - named by the config but not declared, so nothing delivers it from outside the app;
- `extractors` - each called extractor with its call count and byte offsets;
- `extractors_present_never_called` - the names a bundle carries with no call site.

`results.entries` keeps the per-`<data>` reading, with the component, the effective export state and basis, the permission and the enabled flag, so a link on a hidden or guarded component is visible rather than silently counted as reachable.

## Declared limits

- A carrier means the path is named in both places. It does not mean the router accepts it, that the screen behind it is reachable, or that data crosses the boundary.
- The native config is found by shape and location (JSON, plist or XML under `assets/` or `res/raw/`). A config built at runtime, encrypted or fetched from the server is invisible, and its paths appear as manifest-only; the tool says so in its diagnostics when it reads no config at all.
- The extractor patterns are a declared list. A router that extracts paths with a different call is counted as zero call sites: an under-report, not an invented route.
- Sibling `<data>` elements inside one filter merge under Android's matching rules; this counts one entry per element, which is how the manifest is written.
- A manifest value written as a resource reference is reported unresolved rather than guessed.

## What it is not

Not a demonstration. It is a static reachability claim, and the demonstration is the device survey in `engine/mobile_intent_survey.py`. No device, no account, no request: `requests_sent` is 0 in the output, and `files_examined` records the one file it read.

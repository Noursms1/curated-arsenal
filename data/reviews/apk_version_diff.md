# APK Version Diff

Diffs two builds of the same package by what decides where a hunt starts: components that became reachable, filters that added a way in, permissions, deep links, native libraries, the signer and the SDK levels. Ranked by new reach, and the summary names the highest-value signal first.

- **Group:** `apk_analysis`
- **Verified:** no network - reads one local file per side; nothing is installed or executed
- **Checked:** 2026-12-22 against the two builds in `tests/apk_pair_fixtures.py`
- **Example:** `python apk_version_diff.py --apk new.apk --baseline-store baseline/ --json`
- **Merge state:** canonical

## A baseline is what makes it useful

Most programs have no previous build here yet, so the first run has nothing to compare against. Pointed at a store, the first run writes the surface record and says, in the summary, that it recorded a baseline and that the next run produces the delta. The second run reads that record and reports what changed. `--previous OLD.apk` compares two files directly, `--baseline record.json` compares against a record written anywhere, and `--record-out` writes this build's record without keeping a store.

The record is stable on purpose: sorted where order carries no meaning, no timestamps, no paths, no run ids. The same package read twice produces the same bytes, so a diff of two records is a diff of two builds rather than of two runs.

## What it was checked against

Two builds written in `tests/apk_pair_fixtures.py`: v1 has the deep-link activity exported=false and no native library, v2 has it exported, adds a second link on a path prefix, adds an exported activity with an `https` link, a permission, a library and targetSdk 34.

1. **First run.** Against an empty store: `delta` is null, `baseline.recorded` is true, `baseline.first_run` is true, the record file exists with the package, the version code and the one link v1 declares, and the summary says there is no previous version to compare.
2. **Second run.** The component that became exported is named, its `why` is "became exported (explicit)", its `reachable_by` is "any app on the device", it carries the new link as a new entry point, and the ranking puts it first. The permission, the library, the two new links and the SDK move from 28 to 34 are all reported; the guarded receiver, exported in both builds, is not called new.
3. **The reverse direction** reports the same component under `no_longer_reachable` with "no longer exported", and nothing under `newly_reachable`.
4. **The same build twice** is empty: no ranked signals, no findings, and a summary that says the attack surface did not change. A tool that reports every component as changed cannot pass this and the case above.
5. **A different signer** is a change, tested at the record level because signing a fixture package needs a key this control does not have: two records that differ only in the certificate produce `signing_changed` and a `signing_identity_changed` signal.

## What a reader receives

`results.delta` with `newly_reachable`, `no_longer_reachable`, `components_added`, `components_removed`, `intent_filter_changes` (with `new_way_in` per change), `permissions_added` and `permissions_removed`, `deeplinks_added` and `deeplinks_removed`, `native_libraries_added` and `native_libraries_removed`, `signing_changed`, `sdk_changed` (with `exported_semantics_changed`), `ranked` (score, signal, component, why) and `headline`. `results.record` is the surface record this run wrote, so a reader can diff it themselves.

The ranking is the point of the tool. A component that is newly exported, unguarded and carrying a new filter scores 100 and leads the summary; a new deep link on a component that was already reachable follows; a new permission, a signer change and an SDK move come after, because none of them adds reach on their own.

## Declared limits

Zero network requests, one local file per side, nothing executed. The signing record names the certificate each scheme carries and does not re-verify the digests over the bytes: that is `apk_provenance`'s job, and `digest_verified: false` in the record says so rather than leaving a reader to assume a check that did not run. A manifest value written as a resource reference is unresolved, so a version name or a permission that arrives through `@string/...` reports null rather than a guess. The diff is of the declared surface: a component whose code changed to start honouring an intent is not a change this tool can see.

## Where it can mislead

A baseline recorded from one build and compared with a different program's build is a comparison of two apps, which is why the record carries the package id and the signer. An empty delta means the declared surface did not change, not that the app did not change. And a component that became exported without gaining a filter is still reported as reachable: the export is the change, and whether anything can address it is the next question, which `apk_deeplink_map` answers.

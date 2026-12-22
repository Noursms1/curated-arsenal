# Android Manifest Audit

Reviews the merged Android manifest inside an APK you maintain: package, declared SDK levels, debug, backup and cleartext flags, and every component the platform would expose, with the declared and the effective android:exported value side by side. Reads plain XML or compiled AXML, needs no network, Android SDK or device, and extracts nothing to disk.

- **Group:** `build_audit`
- **Verified:** works - ran against a synthetic APK and printed the manifest report
- **Checked:** 2026-12-17 by `scripts/verify_tools.py` against a local target
- **Example:** `python android_manifest_audit.py fixture.apk --network-config network_security_config.xml`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a synthetic APK built byte by byte in
`scripts/verify_tools.py` (`synthetic_android_apk()`), whose AndroidManifest.xml
is compiled binary XML the way a real build carries it. The tool's own tests
also build the same manifest in plain XML and in both binary string-pool
encodings and require the three reports to be identical. No real application,
no program asset, no credential.

## The export value it reports

`android:exported` as written is not what the platform acts on. A component that
declares an intent filter and no `android:exported` is exported when the app
targets API 30 or lower, and not exported from API 31, where the build requires
the attribute to be declared at all. The report carries both values per
component - `declared_exported` (`null` when absent) and `effective_exported` -
with `exported_basis` naming the rule that produced the second one, and an
`exported_resolution` block naming the targetSdk it applied and where that number
came from (declared, or the platform's fallback to minSdk). A component the
platform would expose is always named; nothing is dropped for lacking the
attribute.

The version this replaced listed only the declared true values. On a targetSdk 28
superapp that is a fraction of the reachable surface: on the build this was
checked against, the declared count was 10 and the effective count 22, and the
two components worth reading first were both in the 12 that were exported by
default.

## Limits

A value that comes from the resource table is not resolved, so an
`android:exported` set through a resource reads as unset, and a `<data>` element
whose `android:scheme`, `host` or `path` is a resource reference is reported as
`@0x7f...` rather than as its value. No signature, no credential and no
filter-content inspection, and no runtime behaviour. Tested against synthetic
manifests rather than a compatibility corpus: for a manifest this parser refuses,
pass the decoded output of `apkanalyzer manifest print path/to/app.apk` instead.

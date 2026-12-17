# Android Manifest Audit

Reviews the merged Android manifest inside an APK you maintain: package, declared SDK levels, debug, backup and cleartext flags, and components counted by declared export status. Reads plain XML or compiled AXML, needs no network, Android SDK or device, and extracts nothing to disk.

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

## Limits

A value that comes from the resource table is not resolved, so an
`android:exported` set through a resource reads as unset. No signature, no
credential and no filter-content inspection, and no runtime behaviour. Tested
against synthetic manifests rather than a compatibility corpus: for a manifest
this parser refuses, pass the decoded output of
`apkanalyzer manifest print path/to/app.apk` instead.

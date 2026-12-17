# iOS App Plist Audit

Reviews the main app Info.plist inside an iOS IPA you maintain: bundle id, App Transport Security flags, exception-domain and URL-scheme counts, file sharing and embedded frameworks. Domain and scheme strings are counted, never printed. No network, Xcode or device.

- **Group:** `build_audit`
- **Verified:** works - ran against a synthetic IPA and printed the plist report
- **Checked:** 2026-12-17 by `scripts/verify_tools.py` against a local target
- **Example:** `python ios_app_plist_audit.py fixture.ipa`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a synthetic IPA written in
`scripts/verify_tools.py` (`synthetic_ipa()`), one app bundle with a binary
Info.plist and one framework. The tool's own tests read the same plist in both
the binary and the XML encoding and require the same report. No real
application, no program asset, no credential.

## Limits

Only the one top-level app bundle is read: extensions and nested bundles are
ignored, and an IPA with two top-level apps is refused rather than guessed at.
No signature, entitlement or provisioning-profile validation, and no inference
about what the app does at runtime. A flag that is absent is reported as null,
which means "not declared", not "disabled".

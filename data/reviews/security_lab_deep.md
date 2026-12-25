# security_lab_deep

Reads one Android package with the tools a package needs, inside a container built for them: androguard for the manifest as Android reads it (every component, whether it is exported, the permission that guards it and the filters it answers), the DEX tables and the credential-shaped literals with the DEX they sit in; apktool for the decoded manifest, the resource table and the config files; jadx for what the code does with what it receives.

**What it is.** One Android package read by the tools a package needs, inside a
container built for them: androguard for the manifest as Android reads it and the
DEX tables, apktool for the decoded resources, jadx for what the code does with
what it receives.

**Why a second image.** `docker/security-lab/` is `scratch` with four binaries and
no interpreter, and its containment claims are true because there is nothing in it
to run. A Python package and two JVM programs cannot live there: they bring
interpreters that execute arbitrary input. That is a different risk, so it gets a
different boundary, and the first image's claims stay as strong as they were.

**The questions it answers, and the ones it refuses.** components and config
(dex_surface, manifest), behaviour (decompile, dex_surface), signing as *carried*
(dex_surface). Refused by name: `signature_verify` (apksigner - the certificate is
carried, not verified), `resources_resolved` (aapt2), `native_surface` (the first
image's ELF readers over extracted `lib/*.so`), `intent_taint` (a dataflow engine),
`secrets_scan` (yara over every archive member). A report that is short because a
tool was missing must not read like a report that is short because there was
nothing to find.

**What a finding is here.** An exported component with no permission is reachable
by any app on the device - a fact about the manifest. Whether reaching it does
something harmful needs the flow, which this image does not compute, and every
finding says so. A decompiled construct is a lead in `results`, never a finding.

**Measured, on the 2022 Aptoide build of com.coinbase.android (66,354,792 bytes,
sha256 ee549529c9e6f6c02e8209f92aae13b0a24013a4763d42a2996bf16641969340):** 79
components (24 activities, 1 alias, 23 services, 17 receivers, 14 providers); 5 app
components exported with no permission, including `IntentForwardingActivity` and
`PlaidOAuthRedirectActivity`; 7 DEX, 46,021 classes, 354,260 methods, 342,672
strings; one credential-shaped literal, in `classes3.dex`, whose largest package is
`com.google.android.gms.internal.ads` - the ambiguity the stdlib reader left open,
resolved by attribution rather than by guessing; the certificate is
`CN=Coinbase, Inc.`, self-issued, sha1_rsa, and there is no v2/v3 signing block.
The read took 18 s at ~890 MB peak.

**Limits, declared.** The literal is attributed to its DEX, not to its class
(`owner_resolved: false`). The decompiled tree never leaves the container: the
summary carries counts, digests and evidence lines, and the tmpfs dies with the
container, so a host never holds megabytes of attacker-controlled source. A
package whose manifest androguard's `APK` refuses is still read for its components
from the archive directly, and the stage that failed says so.

# APK Provenance

Proves where an APK came from, from the file alone: whose certificate signed it, whether the v1 manifest and the v2/v3 signing block cover these exact bytes, and whether the signer is the vendor the run expects.

- **Group:** `apk_analysis`
- **Verified:** no network - reads one local file; nothing is installed or executed
- **Checked:** 2026-12-22 against the APK this repository signs in `tests/apk_signing_fixtures.py`, and against two real packages where its verdicts were compared with `apksigner`
- **Example:** `python apk_provenance.py --apk sample.apk --expected-cn "Vendor Ltd" --expected-signer-sha256 <sha256> --json`
- **Merge state:** canonical

## Why it exists

A package obtained from a mirror is a claim about an app, and the claim belongs to the mirror. The 03:19 acquisition run got `com.coinbase.android` from Aptoide and rejected the same app from Uptodown, because Uptodown served a repack carrying its own certificate, injected libraries and a hash the listing did not publish. Both checks that made that decision lived in the operator's head and in a shell history: `openssl` against `META-INF/CERT.RSA`, and a hand comparison of the certificate against the hash the mirror published. A check that only exists in a person's hands is not a check the chain has.

This tool is that decision, in code: every scheme in the container is verified against the file's own bytes, every signer is parsed and fingerprinted, and the comparisons the run depends on - the expected identity, the published hash, the package id - are made rather than remembered. The verdict is `proven` only when a signature verifies over these bytes and every comparison that was asked for holds.

## What it was checked against

`tests/apk_signing_fixtures.py` signs a container with keys written into the module:

- two RSA-2048 key pairs, one the vendor and one the mirror;
- a self-signed X.509 certificate built field by field by the fixture's own DER writer, so the fingerprint a test asserts is derived from the constants rather than pasted from an openssl run;
- the JAR manifest, with a SHA-256 digest per entry computed from the entries the builder wrote;
- `CERT.SF` with the whole-manifest digest and the `X-Android-APK-Signed: 2` rollback attribute;
- a PKCS#7 `SignedData` over `CERT.SF`, signed with the vendor key;
- a v2 block whose content digest is computed over the three sections the format defines, signed over its own `signed data`.

Nothing in the fixture parses a signature. The fixture only writes.

Three checks, and the second is the one that makes the first worth anything:

1. **Ground truth.** The signer's fingerprint, its common name, the scheme list and the entry list are known because the builder wrote them. The test asserts them exactly, including that both schemes name the same certificate when the same key signed both.
2. **Differential.** The same builder with one byte flipped inside an entry is not proven, and the finding names the digest that failed; the untampered build of the same container is proven. A check that reports success without being able to fail cannot pass both.
3. **Identity.** A container signed by the mirror key is a perfectly valid signature and is still refused when the run expects the vendor: `signature_verified` is true, `signer_matches_expected` is false, and the finding says which name signed it. A v1 signer and a v2 signer that disagree are reported as a disagreement.

## The real packages, and the verifier it was compared with

Two packages, both read on 2026-12-22:

| package | size | schemes | signer | tool verdict |
| --- | --- | --- | --- | --- |
| `com.coinbase.android` (Aptoide, md5 `b7115671…`) | 66,354,792 | v1 + v2 | CN=`Coinbase, Inc.`, sha256 `416ae0ce…` | proven |
| `org.fdroid.fdroid` (f-droid.org, 1021050) | 11,904,560 | v1 + v2 + v3 | CN=`Ciaran Gultnieks`, sha256 `43238d51…` | proven |

`apksigner` from Android build-tools 34 was run on the same files as the outside check, because a digest formula written here and checked only by the tests written here is a thing compared with itself:

```
apksigner verify --verbose --print-certs coinbase-aptoide.apk
  Verified using v1 scheme: true
  Verified using v2 scheme: true
  Signer #1 certificate SHA-256 digest: 416ae0ce1121e9c6a6b0b7c6b5d1d9ba2b9b23a14f4f1b9a87e03b498e20cf3b
```

Both agree: same schemes, same certificate, same fingerprint. The first draft of the digest was wrong - it used `0xa5` for the top-level prefix and omitted the per-chunk length - and it reported both packages as tampered while `apksigner` reported them as verified. That is the failure the outside check exists to catch, and it is why the formula now follows the published definition with both prefixes: `H(0xa5 || uint32 chunk length || chunk)` per chunk, `H(0x5a || uint32 chunk count || chunk digests)` on top.

The Coinbase package is also the correction of a claim made earlier in the night: it does carry a v2 block (`X-Android-APK-Signed: 2`, block at offset 65,316,086). The earlier run reported "no APK Signing Block (v2)" because `apksigner` was not on the host and the absence of a tool was read as the absence of a signature.

## The policy gate, and why the stage is an argument

`config/mobile_stages.json` records what each program's live policy says about the four Android stages, with the sentence each state rests on. A run that names a program and a stage is refused before anything is read when the record does not permit that stage:

| program | discover | unpack | analyse | produce |
| --- | --- | --- | --- | --- |
| coinbase | not governed | offline | offline | **silent - refused** |
| paypal | not governed | offline | offline | **silent - refused** |
| playtika | not governed | offline | offline | **silent - refused** |

- **Not governed.** Obtaining a copy from a third party and proving its signature touches none of the program's assets, so the policy has nothing to say about it.
- **Offline.** Reading a package already held is the class `config/program_rules.json` already runs under, and it stays available where a program forbids scanners.
- **Silent.** Building an app that exercises the program's product is testing, and none of the three policies permits it. Coinbase's policy does not mention a mobile app, reverse engineering or device testing at all; PayPal's mobile section says which vulnerability classes are in scope and not that a proof of concept may be run; Playtika governs traffic from scripts and pays mobile best-practice findings only with a working proof of concept, which is the stage it does not permit. The refusal is `stage_silent_in_policy`, and the detail says the policy does not address it rather than that it forbids it.

A program with no record refuses every governed stage with the same class: a stage with no recorded sentence is refused.

## Declared limits

Zero network requests, one local file, nothing executed. RSA PKCS#1 v1.5 signatures are verified; RSASSA-PSS, ECDSA and DSA are named and refused with `signature_algorithm_unsupported` rather than reported as verified, and a package that uses only those refuses the run. v3 proof-of-rotation lineage and source stamps are parsed for presence and not validated. A certificate is read as bytes: subject, issuer, validity and key are reported, and expiry and chain are not judged. The v1 check verifies the manifest's digests and the PKCS#7 signature over `CERT.SF`, and does not verify the per-entry digests inside `CERT.SF`; the manifest digest covers that file. Entries under `META-INF/` are excluded from the "not covered" count when they are the signature itself.

## Where it can mislead

A verified signature proves the bytes, not the build: a vendor can sign a vulnerable app, and `proven` says only that this file is the vendor's. A signer's common name is a string in a certificate the signer chose; the fingerprint is the fact, and a run that compares only the common name is comparing a claim. A package that verifies against the vendor's certificate but whose hash differs from what a listing publishes is still the vendor's build and still not the file the listing describes - both checks are reported separately for that reason. And an unsigned package is not evidence of tampering: it is a package nobody signed, which is a different sentence.

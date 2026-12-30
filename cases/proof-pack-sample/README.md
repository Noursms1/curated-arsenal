# The proof-pack sample

One synthetic Android app, one policy document, one customer's evidence, and the
pack Arsenal produces from them. It is the sample the product is shown with, so
everything in it is here to be read: the app's source, the customer's files, the
record of the run the supported claim rests on, and the pack itself.

**Synthetic.** The company, the program, the tester and the app were written for
this case. The package id is under `.example`, which nobody can register, and the
build is signed with the case's one fixed test key, whose fingerprint is pinned in
`signer.json`. Nothing here is a real application and nothing was tested against
anybody's system.

## What is in the case

| path | what it is |
| --- | --- |
| `app/` | the app's source: one exported activity that answers a share with a fixed token, one service that is not exported |
| `inputs/policy.md` | the scope and policy document the customer says authorises the work |
| `inputs/evidence/report.txt` | the customer's report, as they sent it |
| `inputs/evidence/logcat.txt` | the customer's device log, as they sent it |
| `inputs/evidence/screenshot.png` | the screenshot attached to the third claim |
| `inputs/claims.json` | the three claims, in the customer's words |
| `inputs/intake.json` | the hashes of those files, recorded when they arrived |
| `local-run/observation.json` | what the emulator run observed, with the run URL, the commit and the hash of the build it ran against |
| `sample.apk` | the build that run installed, which is the build the pack is about |
| `signer.json` | the fingerprint of the one test key the build is signed with; nothing installs a build signed by any other |
| `signed.json` | which commit and which unsigned build the signed `sample.apk` came from, and the certificate that signed it |
| `out/proof-pack.md` | the pack, as a reader reads it |
| `out/proof-pack.json` | the same pack, as the next tool reads it |
| `out/evidence/` | the redacted copies of the customer's files that the pack keeps |

## The three claims

- **C-1, supported.** Any app can start the exported share activity and it
  answers with a token. Arsenal reads the export state from the delivered copy
  itself, and the answer was observed in Arsenal's own run on an emulator, with
  the harness declaring no permissions and the run record naming this build's
  hash.
- **C-2, not_supported.** The token is the signed-in user's session token, so any
  app can take over an account. The run that received the token carried no
  account and was answered anyway, and the value is a string literal compiled into
  the build. Access exists; the impact the claim needs does not.
- **C-3, cannot_determine.** The app leaks session tokens, screenshot attached.
  The screenshot is the customer's and unverified, and nothing ties it to this
  build: no raw intent, no hash, no version. It may be real. The pack cannot
  attest to it.

## How it is produced

The app is built and run by `.github/workflows/proof-pack-sample.yml`: the
harness is built from `harness/intent`, the sample from `app/`, a headless
emulator boots, the harness sends one ordinary `SEND` intent, and the run writes
`local-run/observation.json` and commits it back with the build. The pack is then
built from that record:

    python3 scripts/build_proof_pack_sample.py
    python3 scripts/build_proof_pack_sample.py --check

`--check` compares the committed pack with what the pipeline produces now,
excluding the clock and the measured timings, which are measurements rather than
claims.

Rebuilding the app needs the Android SDK build-tools:

    bash scripts/build_proof_pack_sample_apk.sh --unsigned /tmp/sample.apk /tmp/unsigned.json
    scripts/sign_proof_pack_sample.sh /tmp/sample.apk /tmp/unsigned.json <passphrase-file>

A rebuild is a different build with a different hash, so the committed
`sample.apk` and the observation that names it stay together: the pack refuses an
observation whose build hash is not the hash of the file the pack is about.

# Proof pack: Northwind Tickets 4.2.1, three claims from a mobile testing company

Case `pp-northwind-tickets-4-2-1`, produced by Curated Arsenal from the files the customer sent. Nothing in this pack was sent to, installed on, or run against the customer's target.

> Synthetic case: the app, the policy and the customer's evidence were written for this sample, and the package id is under .example.
> Arsenal sent no request to any host, installed nothing on the customer's device and ran nothing against their target. The runs below record zero requests.

Three claims about one build. One is contradicted by the evidence: what the activity returns is a constant in the build, not a credential issued to a session. Two cannot be determined from it, and the pack names the loop each one is missing: the caller's identity was never recorded, and the screenshot is not bound to this build. A pack that answered all three the same way would be worth nothing to the person who sent the build.

## What the words mean

Three verdicts, about the evidence and never about the app.

| verdict | what it rests on |
| --- | --- |
| `supported` | every critical link is Arsenal's own reading, run or quote |
| `unsupported` | the evidence contradicts the claim |
| `cannot_determine` | a critical link is the customer's unverified evidence, is missing, or was checked and is inconclusive, and the pack names which |

Every item carries one tag, and a claim is only as strong as the weakest tag in its critical chain.

| tag | what it is |
| --- | --- |
| `recomputed_from_supplied_apk` | computed by Arsenal from the APK it holds |
| `observed_in_local_run` | observed by Arsenal in a run it made itself |
| `quoted_from_policy_snapshot` | quoted from the policy document Arsenal was given |
| `quoted_from_build_source` | quoted from the build's own source at the commit the signed build records |
| `client_supplied_unverified` | supplied by the customer, not verified by Arsenal |
| `derived` | computed from other items, and no stronger than the weakest of them (never a final tag: it resolves to its weakest input) |
| `missing` | the check did not run, or nothing was supplied |
| `contradicted` | the evidence says the opposite |

This pack does not say that the app is free of vulnerabilities; that a vulnerability is confirmed; that a report will be accepted or paid; that the customer is authorised, beyond what their own policy file says.

## How this pack argues

Reads a run the way the person who triages it will: what is claimed, what proves it, and what the program's own sentence allows.

This section is a perspective (`triager`), distilled on 2026-12-30. It decides the order of the questions below and the words around them, and it decides no verdict: every verdict in this pack is computed from the tags in `engine/proof_pack.py`, and a perspective that disagreed with one would change no word of it.

It is distilled from this repository's own refusal record and the catalogue it ships, not a person's public writing. There is no named individual behind this perspective, and none is claimed.

| the reviewer asks | what this pack answers with |
| --- | --- |
| What is claimed? | 3 claim(s): 1 unsupported, 2 cannot determine. |
| What proves it? | the weakest link in each claim's chain: `missing`, `contradicted`, `missing`. |
| What does it refuse to say? | 4 thing(s), in the pack's own words: `that the app is free of vulnerabilities`, `that a vulnerability is confirmed`, `that a report will be accepted or paid`, `that the customer is authorised, beyond what their own policy file says`. |
| What is still missing? | 4 gap(s), by what each one needs: `the vendor's build identity`, `a policy sentence covering static analysis of a supplied build`, `the researcher attestation`, `L8`. |
| What did the run not touch? | 3 tool run(s) recorded, each with the requests it sent: `apk_surface`, `android_manifest_audit`, `apk_deeplink_map`. |
| What is the artefact? | `northwind-tickets-4.2.1.apk`, 8595 bytes, tagged `client_supplied_unverified`. |
| How much of the taxonomy can this build describe? | 14 of 16 library classes mapped, 2 refused. |
| How long did it take, and what was not measured? | 1 of 7 phase(s) measured; not measured: `intake (hash the supplied files)`, `pipeline run (three readers over the build)`, `pack assembly and verdicts`, `human review` and 2 more. |

### Where this perspective stops

The argument above is only as good as these limits, so they travel with it:

- This is a snapshot of judgement, not a measurement: it ranks the catalogue as it stood at the commit named above, and a tool added after that is unranked.
- It cannot tell you whether a finding is a duplicate. Neither the HackerOne API nor this repository holds a program's report history - the eight questions the API cannot answer are listed in engine/class_selection.py.
- It cannot judge severity, exploitability or payout. It can only ask whether the evidence supports the claim.
- It cannot make a forbidden tool allowed, or an allowed one forbidden. Permission is the gate's, read from the program's own sentence, and this layer is not consulted for it.
- It cannot see the target. Every fact in a pack comes from a recorded run; the perspective only decides the order of the questions.
- It does not know a program's private history: its prior reports, its triagers' habits, or the reports another researcher already has open.
- Distillation keeps the frameworks and loses the intuition: where a human reviewer would smell something, this layer has nothing to say.

And the boundaries this layer may not cross, in its own words: the program's policy gate (engine/program_rules.py, engine/step_policy.py); the scope gate (engine/engagements.py authorize); the class filter (engine/class_filter.py); a run's verdict, or a pack's verdicts (engine/proof_pack.py judge and expected_verdict); whether a row is runnable or ticked.

## The verdicts

| # | claim | verdict | weakest link |
| --- | --- | --- | --- |
| 1 | Any app on the device can start com.northwind.tickets/.share.ShareReceiverActivity, and the activity answers it with a token. | **cannot_determine** | `missing` |
| 2 | The token the share activity returns is the signed-in user's session token, so any app on the device can take over an account with one intent. | **unsupported** | `contradicted` |
| 3 | The app leaks account session tokens to any caller. Screenshot of the returned token attached. | **cannot_determine** | `missing` |

## Coverage: the classes this build can file, and the ones it refuses

A finding is filed under an entry in the taxonomy the receiving platform uses. The class library is what this build can describe, and this is the mapping between them, computed from the class map and checked against the vendored taxonomy rather than remembered.

14 of the library's 16 classes map to an entry in Bugcrowd Vulnerability Rating Taxonomy 1.19.1, and 9 of those need a variant chosen before a priority exists. 2 are refused: `android_insecure_build`, `android_dangerous_permission`, each with `vrt_class_unmapped` rather than the nearest heading. The mapping was read against the taxonomy on 2026-12-22.

| | |
| --- | --- |
| library classes | 16 |
| mapped to an entry | 14 |
| of those, needing a variant chosen first | 9 |
| refused, the taxonomy does not describe them | 2 |
| taxonomy | Bugcrowd Vulnerability Rating Taxonomy 1.19.1, released 2026-07-08 |
| taxonomy file sha256 | `de0ef852121210635be0f1571160d78253e51136fedd0cc92d5635804682a821` |
| mapping read against the taxonomy | 2026-12-22 |

These classes are refused rather than pushed into the nearest heading, because a forced category is a report a triager reclassifies. A finding in one of them gets the refusal code beside it, and the pack still describes it.

- `android_insecure_build`: `vrt_class_unmapped`. The taxonomy has no entry for a package built debuggable or allowing cleartext: the nearest entries are about backup being enabled and about cleartext traffic between a client and a server, and neither describes a build flag in a manifest. Forcing it would file the finding under a heading a triager has to correct. Candidates a person can choose from: `mobile_security_misconfiguration.auto_backup_allowed_by_default`, `insecure_data_transport.cleartext_transmission_of_sensitive_data`.
- `android_dangerous_permission`: `vrt_class_unmapped`. No entry describes a package's requested permissions. The one entry that reads like it, Over-Permissioned Credentials on Storage (P2), is about credentials sitting on storage with more access than they need, which is a different subject with a different impact. Candidates a person can choose from: `insecure_os_firmware.over_permissioned_credentials_on_storage`.

## The artefact

| field | value | tag |
| --- | --- | --- |
| file | northwind-tickets-4.2.1.apk | `client_supplied_unverified` |
| sha256 | `3be7b33ca958fcc61eb7a238013b547283062499273897828048af35b76df0ef` | `recomputed_from_supplied_apk` |
| bytes | 8595 | `recomputed_from_supplied_apk` |
| package | com.northwind.tickets | `recomputed_from_supplied_apk` |
| signature | signed by the case's one test key, EA:EE:79:B6:5E:A2:1E:62:DB:A7:5E:29:63:F4:87:E1:8F:47:BB:E3:75:E5:38:50:DB:F6:DE:9C:A7:47:58:B9, which is not the vendor's | `recomputed_from_supplied_apk` |
| build identity | the build is what the customer says it is: the signature is the sample's own test key, and Arsenal did not obtain the file from the vendor | `client_supplied_unverified` |

Nothing in this pipeline modifies or re-signs a build. The bytes and the signature in this pack are the ones the local run installed.

The hash detects any difference from the bytes that arrived at Arsenal. It does not by itself establish chain of custody, it does not prove the file is the vendor's published build, and it does not make anything else in this pack true.

| member | bytes | sha256 |
| --- | --- | --- |
| `AndroidManifest.xml` | 2276 | `c8d37672149b4d0246bc0b7f49ebb5121bbfccfa4cf696b08c127c00bd4011d0` |
| `resources.arsc` | 40 | `1fa3cb291285348ec1b33c85e7317d989467707f4791c4e5302f2d312d1e18c8` |
| `classes.dex` | 1460 | `d4baaec2adadb7b15aad15dae513d5b98b081077e53da35f0382bc08e07225f0` |
| `META-INF/PROOFPAC.SF` | 412 | `d2853f55f10c6ec15a21fdb7067e4aff648ef4f5906119080e8f6d8208b5cbda` |
| `META-INF/PROOFPAC.RSA` | 1276 | `4639d98b2edf7c18cdc2dee00a1bdbdea827b21efd4ff353d7e77aeece7afbbf` |
| `META-INF/MANIFEST.MF` | 285 | `45df7acbc958cb1f7c4f55d72cc78592f00699a75d42ad15cb1e67b6cdd3de70` |

## Manifest and intent surface

Read by Arsenal from the manifest of the delivered copy. `effective` is what the platform does, which is not always what the attribute says.

| kind | component | declared exported | effective exported | basis | permission |
| --- | --- | --- | --- | --- | --- |
| activity | `.share.ShareReceiverActivity` | not declared | True | intent_filter_default_exported | none |

The deep links the manifest declares, and the component each one reaches:

| link | component | reachable by another app |
| --- | --- | --- |
| `northwind://share` | `.share.ShareReceiverActivity` | reachable by any app |

The manifest declares: activity: 1 exported, 0 declared not exported; service: 0 exported, 1 declared not exported.

Export state is resolved for the platform, not for the attribute: a component with an intent filter and no android:exported is exported on a targetSdk below 31.

## What Arsenal's own readers reported

A detection is a check that fired. It is not a verdict about the app and it carries no claim on its own.

| reader | detection | severity | what it saw |
| --- | --- | --- | --- |
| `apk_surface` | Exported activity: .share.ShareReceiverActivity | medium | activity .share.ShareReceiverActivity is reachable by another app: it declares an intent filter and no android:exported, and the app targets API 30, where the platform default is exported; no permission guards it, so any app on the device can start it; answers 1 intent filter(s) for android.intent.action.SEND |
| `android_manifest_audit` | Exported activity: .share.ShareReceiverActivity | medium | activity .share.ShareReceiverActivity is reachable by another app: it declares an intent filter and no android:exported, and the app targets API 30, where the platform default is exported; no permission guards it, so any app on the device can start it; answers 1 intent filter(s) for android.intent.action.SEND |
| `apk_deeplink_map` | northwind://share reachable by any app: .share.ShareReceiverActivity | high | .share.ShareReceiverActivity declares northwind://share on activity, which is exported (filter_exported_before_target_31), not disabled, and guarded by no permission; the DEX names 0 key(s) and 0 candidate screen name(s) for it |

## The policy, quoted or its silence recorded

The document is the customer's: `policy.md`, sha256 `66dcb837634285c63ec0d851b8014a065d9167243db03a08d36401990acc33ce`, `client_supplied_unverified`.

- **analyse**: the document does not address this. Silence is recorded, and silence is not permission (`missing`).
- **produce**: quoted, "- Automated scanners are not permitted against our production API. Test accounts" (`quoted_from_policy_snapshot`)

## Finding 1: this finding cannot be determined from the evidence you sent

Any app on the device can start com.northwind.tickets/.share.ShareReceiverActivity, and the activity answers it with a token.

**cannot_determine.** The claim cannot be determined: L9 is missing (the caller's identity is not recorded, so nothing in this pack says the intent came from a different app, under a different UID, outside the target's process, on the Android version the run names. Exported, and a run that answered it, is reachability; it is not proof that any app on the device can do it. Missing: 1 the harness package and the UID it ran as (missing probe.caller.harness_package, probe.caller.harness_uid); 2 a separate application, signed with a different certificate (missing probe.caller.harness_certificate_sha256, probe.caller.target_certificate_sha256, probe.caller.certificates_differ, probe.caller.uids_differ); 3 not a shell, not root, not instrumentation, not the target's UID, as the system reports the caller (missing probe.caller.harness_uid, probe.caller.target_uid, probe.caller.harness_uid_is_application, probe.caller_chains.dumpsys.uid, probe.caller_chains.dumpsys.package); 6 the component's exported state, its enabled state, and whether android:permission guards it (missing probe.enabled, probe.permission); 7 the Android version and the API level (missing probe.device.api, probe.device.release)).

| link | tag | what it shows |
| --- | --- | --- |
| `L1` | `recomputed_from_supplied_apk` | the component declares an intent filter for android.intent.action.SEND and no android:exported, on a targetSdk 30 build where the platform exports it; no android:permission guards it, and two readers of the same container agree (basis intent_filter_default_exported) |
| `L2` | `observed_in_local_run` | a harness declaring no permissions sent one SEND intent and the activity answered started_with_result with token=NW-DEMO-TOKEN-0001 and account=none; the run names this build's hash and the device it ran on (API 30) |
| `L9` | `missing` | the caller's identity is not recorded, so nothing in this pack says the intent came from a different app, under a different UID, outside the target's process, on the Android version the run names. Exported, and a run that answered it, is reachability; it is not proof that any app on the device can do it. Missing: 1 the harness package and the UID it ran as (missing probe.caller.harness_package, probe.caller.harness_uid); 2 a separate application, signed with a different certificate (missing probe.caller.harness_certificate_sha256, probe.caller.target_certificate_sha256, probe.caller.certificates_differ, probe.caller.uids_differ); 3 not a shell, not root, not instrumentation, not the target's UID, as the system reports the caller (missing probe.caller.harness_uid, probe.caller.target_uid, probe.caller.harness_uid_is_application, probe.caller_chains.dumpsys.uid, probe.caller_chains.dumpsys.package); 6 the component's exported state, its enabled state, and whether android:permission guards it (missing probe.enabled, probe.permission); 7 the Android version and the API level (missing probe.device.api, probe.device.release) |

What evidence would change this verdict: A run that records its own caller: the harness's package name and the UID it ran as, both signing certificates, the target's UID, the component's enabled state and whether android:permission guards it, the Android version with the API level, the build's hash and the raw result. Arsenal can make that run; until one exists, the claim rests on Android's general rule and on reachability, not on anything observed about who called.

`L1` says: Exported activity: .share.ShareReceiverActivity

`L2` says: account=none; token=NW-DEMO-TOKEN-0001

Shown beside the claim, and not part of what decides it:

| item | tag | what it shows |
| --- | --- | --- |
| `L3` | `recomputed_from_supplied_apk` | the token the harness received, NW-DEMO-TOKEN-0001, is byte-identical to a string literal in classes.dex, so it is compiled into the build and is the same in every install |

Reproduction, from the links above:

1. Read the component in the manifest of the delivered copy: an intent filter and no android:exported on a targetSdk 30 build. (link L1)
2. Install the build and a harness that declares no permissions, then send one ordinary SEND intent from the harness and read the result. (link L2)

## Finding 2: this finding is not supported by the evidence you sent

### The claim

The token the share activity returns is the signed-in user's session token, so any app on the device can take over an account with one intent.

### What the evidence actually establishes

- `L1` (recomputed from the APK): the component declares an intent filter for android.intent.action.SEND and no android:exported, on a targetSdk 30 build where the platform exports it; no android:permission guards it, and two readers of the same container agree (basis intent_filter_default_exported)
- `L2` (observed in a local run): a harness declaring no permissions sent one SEND intent and the activity answered started_with_result with token=NW-DEMO-TOKEN-0001 and account=none; the run names this build's hash and the device it ran on (API 30)
- `L13` (recomputed from the APK): two comparisons Arsenal recomputes: the delivered file's sha256 equals signed.sha256 (3be7b33ca958fcc61eb7a238013b547283062499273897828048af35b76df0ef), and the signature certificate the readers read out of the delivered file is the certificate signed.json names (eaee79b65ea21e62dba75e2963f487e18f47bbe375e53850dbf6de9ca74758b9). That makes this file the signed output recorded, signed by that key. It does not make the unsigned build the output of that commit: nothing here rebuilds the commit
- `L4` (the customer's own evidence, unverified): the customer's report states the claim: the returned token is the signed-in user's session token, and they read another rider's ticket history with it
- `L6` (contradicted): the claim needs the returned value to be a session token issued to the signed-in user. The run that received it carried no account (account=none) and was answered anyway, and the value is a compiled constant (L3), so it is not issued per user and cannot be one user's session

### The missing link that would change the verdict

A token that differs between two accounts and is rejected once the account is signed out, captured with the raw intent and the build's hash. The value this build returns is the same constant for every caller.

`L1` says: Exported activity: .share.ShareReceiverActivity

`L2` says: account=none; token=NW-DEMO-TOKEN-0001

`L4` says: FINDING 1 (critical) - account takeover through the exported share activity

`L10` says: public static final String DEMO_TOKEN = "NW-DEMO-TOKEN-0001";

`L11` says: protected void onCreate(Bundle saved) { super.onCreate(saved); Intent result = new Intent(); result.putExtra("token", DEMO_TOKEN); result.putExtra("account", "none"); setResult(RESULT_OK, result); finish();

`L12` says: source_commit=b25d78155e0c222bda649fc219f0e0563171d406 unsigned=1d700b27c2280dca804569fa4fa4381487ae8f0ac338e26c20ec2ca5f49fa05f certificate_sha256=eaee79b65ea21e62dba75e2963f487e18f47bbe375e53850dbf6de9ca74758b9

Shown beside the claim, and not part of what decides it:

| item | tag | what it shows |
| --- | --- | --- |
| `L5` | `client_supplied_unverified` | the customer's log shows the same token coming back from the same component, and their own follow-up call made with it |
| `L7` | `client_supplied_unverified` | a screenshot of the harness screen showing token=NW-DEMO-TOKEN-0001 |

Reproduction, from the links above:

1. Compare the value the harness received with the string literals in the build. (link L2, L3)
2. Repeat the intent with no account signed in and compare the value. (link L2)

The build returns the same value to a caller with no account, so what the customer has shown is reachability. Reachability is a real property of this build and the first finding says so; it is not an account takeover.

## Finding 3: this finding cannot be determined from the evidence you sent

The app leaks account session tokens to any caller. Screenshot of the returned token attached.

**cannot_determine.** The claim cannot be determined: L8 is missing (no raw intent, no build hash and no version are attached to the screenshot, so nothing ties the screen to this build or to a run Arsenal can repeat).

| link | tag | what it shows |
| --- | --- | --- |
| `L7` | `client_supplied_unverified` | a screenshot of the harness screen showing token=NW-DEMO-TOKEN-0001 |
| `L5` | `client_supplied_unverified` | the customer's log shows the same token coming back from the same component, and their own follow-up call made with it |
| `L8` | `missing` | no raw intent, no build hash and no version are attached to the screenshot, so nothing ties the screen to this build or to a run Arsenal can repeat |

What evidence would change this verdict: The raw intent and the device log from the run that produced the screenshot, with the APK hash and the version, so the same intent can be replayed against the build in this pack.

`L5` says: 12-21 18:31:19.550  4102  4102 I Harness : result extras token=NW-DEMO-TOKEN-0001 account=none

Reproduction, from the links above:

1. Read the screenshot the customer supplied. (link L7)
2. Check whether any raw intent, build hash or version came with it. (link L8)

Nothing here contradicts the screenshot. What is missing is what would tie it to this build, and that is a different thing from it being false.

## Gaps

| what is needed | finding | why it is missing | who can settle it |
| --- | --- | --- | --- |
| the vendor's build identity | the pack | the APK is signed with the case's own test-only key, not the vendor's, so nothing ties it to the vendor's published build | customer |
| a policy sentence covering static analysis of a supplied build | the pack | the document does not address reading a build you were sent, and silence is recorded rather than read as permission | customer |
| the researcher attestation | the pack | the attestation that the work was directly discovered, tested and understood is the customer's to make | customer |
| L8 | C-3 | no raw intent, no build hash and no version are attached to the screenshot, so nothing ties the screen to this build or to a run Arsenal can repeat | customer |

## Redaction log

Each supplied file was redacted before this pack kept it. The hash of what was received at intake and the hash of what this pack keeps are both recorded, so the redaction can be checked without the removed values.

**logcat.txt**

| | value |
| --- | --- |
| sha256 at intake | `82e172e26271f2b7d77ee318774ca48608f10aa2ada7de9f9c1b8faaf91be4b9` |
| sha256 as kept | `ca55d94abdcb4fd6e9346dbdab241b452efe31f4c6606796656e65a400cf2839` |

| line | what was removed | rule | why | replaced with |
| --- | --- | --- | --- | --- |
| 8 | infrastructure | `internal_host` | a host inside the customer's own network, which is not theirs to publish | `<redacted:internal_host#1>` |
| 9 | credential | `jwt` | a signed token that authenticates as whoever it was issued to | `<redacted:jwt#1>` |
| 11 | personal_data | `email` | an address that identifies a person, and the account it belongs to | `<redacted:email#1>` |
| 11 | device_identifier | `device_serial` | a serial that identifies one physical handset | `<redacted:device_serial#1>` |
Considered and kept:

| line | what was kept | why |
| --- | --- | --- |
| 7 | subject_value | the value the claim is about: a constant compiled into the sample build, not a credential, and removing it would remove the subject |

**report.txt**

| | value |
| --- | --- |
| sha256 at intake | `e99f676e466f279b298b8ab198201a2e498f007fea3bdfdfec8bdb712ce4ba41` |
| sha256 as kept | `8d16031ec2ac1b7f963797d34a45a4be23c1ad9ed49429c948a5ccff02250c67` |

| line | what was removed | rule | why | replaced with |
| --- | --- | --- | --- | --- |
| 4 | personal_data | `email` | an address that identifies a person, and the account it belongs to | `<redacted:email#1>` |
| 5 | device_identifier | `device_serial` | a serial that identifies one physical handset | `<redacted:device_serial#1>` |
| 18 | infrastructure | `internal_host` | a host inside the customer's own network, which is not theirs to publish | `<redacted:internal_host#1>` |
| 19 | credential | `jwt` | a signed token that authenticates as whoever it was issued to | `<redacted:jwt#1>` |
| 30 | personal_data | `email` | an address that identifies a person, and the account it belongs to | `<redacted:email#1>` |
| 31 | device_identifier | `device_serial` | a serial that identifies one physical handset | `<redacted:device_serial#1>` |
Considered and kept:

| line | what was kept | why |
| --- | --- | --- |
| 17 | subject_value | the value the claim is about: a constant compiled into the sample build, not a credential, and removing it would remove the subject |

**screenshot.png**

| | value |
| --- | --- |
| sha256 at intake | `5a017e229ab3cc73f5190d411a10aa518720df69149951a1f5aef98e07fdf8a7` |
| sha256 as kept | `5a017e229ab3cc73f5190d411a10aa518720df69149951a1f5aef98e07fdf8a7` |

Nothing was removed from this file.

This file is an image. Nothing was removed from it, and nothing in it is verified.

**policy.md**

| | value |
| --- | --- |
| sha256 at intake | `66dcb837634285c63ec0d851b8014a065d9167243db03a08d36401990acc33ce` |
| sha256 as kept | `66dcb837634285c63ec0d851b8014a065d9167243db03a08d36401990acc33ce` |

Nothing was removed from this file.

This document is quoted in full. It is the document the pack quotes, and it is the customer's.

## AI disclosure

Recorded: AI was used in producing this pack. The record below says when, how, and what validated it.

| | |
| --- | --- |
| when | 2026-12-22T13:16:21Z |
| how | an AI assistant wrote the code that assembles this pack and the prose it prints. It did not read the evidence and decide anything: every verdict, hash, policy quote and redaction entry here is computed by the code from the recorded links |
| validated by | the pipeline's own layers: engine/verdict.py for each tool run, engine/proof_pack.py for each verdict, and the tests that fail when either is handed the answer instead of computing it |
| researcher attestation | not recorded |

The researcher attestation is the customer's to make and Arsenal cannot make it for them, so it is listed in the gaps rather than signed here.

## Time this pack took

Measured, so a price can be set from cost rather than guessed. This pack sets no price.

| phase | seconds | measured |
| --- | --- | --- |
| intake (hash the supplied files) | not measured | not measured on the record's machine |
| local run (one intent from the harness on an emulator) | 11.640 | yes |
| pipeline run (three readers over the build) | not measured | not measured on the record's machine |
| pack assembly and verdicts | not measured | not measured on the record's machine |
| human review | not measured | no reviewer is attached to this build, so it is not measured rather than recorded as zero |
| communication | not measured | this build does not send the pack anywhere; delivery is the customer's channel |
| formatting (render the pack) | not measured | not measured on the record's machine |

Total of the phases that were measured: 11.640 seconds. Not in that number: intake (hash the supplied files) and pipeline run (three readers over the build) and pack assembly and verdicts and human review and communication and formatting (render the pack) (recorded as unmeasured above).

## The runs behind this pack

A tool verdict says what happened in one run. It is not a verdict about the app, and it is not what decides a claim: the claim's chain does that, above.

| tool | verdict | reason | requests sent | files examined |
| --- | --- | --- | --- | --- |
| `apk_surface` | `found` | found_with_pair | 0 | 1 |
| `android_manifest_audit` | `found` | found_with_pair | 0 | 1 |
| `apk_deeplink_map` | `found` | found_with_pair | 0 | 1 |

The local run is `https://github.com/Noursms1/curated-arsenal/actions/runs/51066497253` at commit `d90116229c108b1df429670fa2209bd230c27cf4`, against a build hashing to `3be7b33ca958fcc61eb7a238013b547283062499273897828048af35b76df0ef`.

Produced 2026-12-22T13:16:21Z.

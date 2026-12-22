# Grab passenger build: what four exported components do with what they are sent

The static pass named the exported surface and ranked it. It could not say what
any component reads or returns, so every candidate sat at the same level: reachable
by another app. This is the call-site reading for the four candidates that pass
produced, from the DEX of the same build.

Reachability is not a finding. A component is called a leak here only where the
code shows data going back to a caller that should not have it. "No guard found"
is an observation about this pass, not a conclusion about the app: a guard that
lives on the server, in a caller's signature, or in a step this reading did not
follow is not visible from these instructions.

## The artefact and how it was read

| field | value |
| --- | --- |
| package | `com.grabtaxi.passenger` |
| version | 5.81.0 (versionCode 50810004) |
| size | 119,106,947 bytes |
| SHA-256 | `84cabefb96671f2a87a9c5bde06f86957f6b9ac113d27663789790f21df630dc` |
| MD5 | `a21dcdc7e66db7dd986706201499e7e8`, the value Aptoide's API publishes for this file |
| source | `https://pool.apk.aptoide.com/appupdater/com-grabtaxi-passenger-50810004-76230203-a21dcdc7e66db7dd986706201499e7e8.apk` |
| signature | v1 and v2 both verify; signer `CN=MyTeksi Sdn Bhd, O=MyTeksi Sdn Bhd, C=MY`, certificate SHA-256 `1f:4d:d5:4c:31:c5:6e:32:be:03:4b:f1:21:1f:aa:51:c4:9f:70:61:a8:ea:ce:04:42:99:75:bf:c0:a5:37:8b`, valid 2012-05-23 to 2039-10-09 |

The signer is the legal entity that publishes Grab's apps and both signature
schemes verify against it, so this is the vendor's build rather than a repack.
No v3 block is present.

**Tools.** `jadx` 1.5.7 (release archive `jadx-1.5.7.zip`, SHA-256
`1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3`), used with
`--single-class` against the single DEX that declares each class, so the class is
decompiled with its own instruction stream and nothing else is interpreted. The
export state and the intent filters come from `android_manifest_audit` 1.1.0 in
this repository; the certificate above from `apk_provenance`. The manifest's
`<data android:scheme>` values are resource references, which neither tool
resolves, so they were resolved by id against `resources.arsc` (`0x7f120500` to
`0x7f120505`, a `string` type entry each). Nothing was installed, started or
contacted; the APK is not in this repository.

**The export rule that applies.** The app declares `targetSdkVersion="28"`, so a
component with an intent filter and no `android:exported` is exported: the
platform default for that target is exported, and `android_manifest_audit` 1.1.0
reports the effective value next to the declared one. Every component below is
reachable by an app holding no permissions.

| component | kind | declared | effective | basis | manifest permission |
| --- | --- | --- | --- | --- | --- |
| `com.grab.pax.deeplink.DeepLinkActivity` | activity | absent | exported | intent filter default | none |
| `com.grab.pax.chat.ChatActivity` | activity | absent | exported | intent filter default | none |
| `com.grab.pax.sdk.auth.activities.GrabAuthActivity` | activity | `true` | exported | declared | none |
| `com.grab.pax.gcm.handlers.ExpressBackgroundNotificationReceiver` | receiver | `true` | exported | declared | none |

None of the four declares a permission, and none of the four checks who called
it: no `checkCallingPermission`, `checkCallingOrSelfPermission`,
`Binder.getCallingUid`, `getCallingPackage` or signature comparison appears in
any of them.

## 1. `com.grab.pax.deeplink.DeepLinkActivity`

**What it answers.** Three intent filters, all `android.intent.action.VIEW` with
`android.intent.category.DEFAULT` and `android.intent.category.BROWSABLE`:

- `grab://open`, `grabfood://open`, `grabtaxi://open`, `myteksi://open` (four
  `<data>` elements, schemes resolved from `0x7f120501`, `0x7f120502`,
  `0x7f120503`, `0x7f120505`, each with `android:host="open"`)
- `geo:` (scheme `0x7f120500`)
- `https://food.grab.com` (scheme `https` with host `0x7f120504`)

**What it reads and where.** `onCreate(Bundle)` calls the injected
`DeepLinkDependenciesProvider`, then runs the block class `DeepLinkActivity$a`,
method `m576invoke()` (the renamed `invoke`, `n.i0.c.a<z>`):

- `intent.getData()` is the only thing read from the intent here. No extra is read
  in this class, and no action or category is inspected: the filter already
  decided those.
- `com.grab.pax.deeplink.s.a(Uri)` compares `getScheme()` with `"geo"`; when it is
  a geo URI, `s.b(Uri)` and `s.a(String)` rewrite it into
  `grab://open?screenType=BOOKING&dropOffAddress=...&dropOffLatitude=...&dropOffLongitude=...&sourceID=GEO_INTENT`.
- `com.grab.pax.deeplink.t.a(Intent)` reads the string extra
  `actions.fulfillment.extra.ACTION_TOKEN` and, when it is non-empty, posts a
  Google Assistant fulfillment status (`CompletedActionStatus`) for that token.
- `com.grab.pax.deeplink.d.a(Context, Uri)` maps the URI to a `DeepLinking` model
  and builds the internal intents: `a(Context, DeepLinking, Uri)` collects them,
  and `a(Context, Intent)` adds `FLAG_ACTIVITY_NEW_TASK | FLAG_ACTIVITY_CLEAR_TOP`
  style flags unless the target is one of four known internal screens.
- `d.a(Uri)` (the private helper at the end of the class) reads the query
  parameter `IS_INTERNAL_DEEPDROP` and treats `"true"` as the internal marker. It
  is a query parameter on the URI, so it is caller-chosen.

**What it does with them.** It routes. `a.m576invoke()` ends in
`startActivity(intent, options)` or `startActivities(Intent[], options)`, where
the options `Bundle` comes from `com.grab.pax.deeplink.y.a.a(Context, Uri)`. The
tracker `com.grab.pax.deeplink.q` records the URI first.

**What it returns.** Nothing. `setResult` does not appear in the class, and there
is no bound service or callback interface: it is an entry point, not a provider.

**Guard.** None on the caller. The only gate is the manifest filter (scheme and
host) and whatever `DeepLinkingManager` does with a URI it does not recognise.

**Verdict.** No data goes back to the caller. What the caller controls is which
internal screen opens, and it can set the internal-deep-drop marker from the URI
itself. Whether that reaches a screen that exposes data is a question about that
screen, and it is not answered by this class.

## 2. `com.grab.pax.chat.ChatActivity`

**What it answers.** One intent filter: action `com.grabtaxi.passenger.chat` with
category `android.intent.category.DEFAULT`, no `<data>` element. Any app can send
that action with any extras.

**What it reads and where.** `onCreate(Bundle)`:

- `getIntent().hasExtra("booking_code")` then `getStringExtra("booking_code")`;
  otherwise `getIntent().hasExtra("asad123")` then `getStringExtra("asad123")`;
  otherwise `ConstantKt.CASH_PAYMENT_ID`, which is the empty string. The value is
  stored in the field `n`, and `onCreate` calls `finish()` and returns when it is
  empty.
- `com.grab.pax.chat.a0.i.c.a(String, RideInfo)` when
  `getIntent().hasExtra("com.grab.pax.chat.EXTRA_RIDE")` is true, with
  `getIntent().getParcelableExtra("com.grab.pax.chat.EXTRA_RIDE")` cast to
  `RideInfo`; otherwise `c.b(String)` with the same booking code.
- `fa()` reads `getIntent().getIntExtra("intent_action", -1)` and calls the view
  model's `q()` when it is `998`, then rewrites the extra to `-1`.

**What it does with them.** The booking code selects the chat thread the view
model loads, and the parcelable is handed to the same view model as the ride the
thread belongs to. The thread itself is fetched by the app under the signed-in
user's session.

**What it returns.** Nothing. No `setResult` in the class; the only result traffic
is `onActivityResult` for the photo-preview child activity it starts itself.

**Guard.** None: no permission, no caller check, no validation of the booking code
beyond being non-empty.

**Verdict.** No data goes back to the caller. The component lets any app open the
user's own chat thread for a booking code the caller already has, and hand the app
a `RideInfo` parcelable to display with it. The chat content is read by the app,
not returned to the sender. No guard was found before the value is used.

## 3. `com.grab.pax.sdk.auth.activities.GrabAuthActivity`

This is the Grab SDK partner sign-in screen, and the only one of the four that
returns anything.

**What it answers.** No intent filter; `android:exported="true"` is declared, so it
is reachable by explicit intent from any app. No permission.

**What it reads and where.** `onCreate(Bundle)` ends in `cb()`, which reads
`getIntent().getExtras()` and then four string extras:

- `GRAB_SDK_PARTNER_APP_ID`
- `GRAB_SDK_PARTNER_SIGNATURE`
- `GRAB_SDK_PERMISSIONS`
- `GRAB_SDK_PUBLIC_KEY`

Each falls back to the empty string. `e(String, String, String, String)` rejects
the call when any of the four is empty, naming the missing ones in
`AuthError(400, "Missing following input data: ...")`. When all four are present,
`com.grab.pax.sdk.auth.activities.c.a(String, String, String, String)` stores them
as `partnerAppId`, `partnerSignature`, `partnerDemandingPermissions` and
`partnerPublicKey` on the view model.

**What it does with them.** The view model calls
`com.grab.pax.e1.f.b.b.a.authorizePartner(partnerAppId, partnerSignature,
permissions, ...)`, which returns a `PartnerAuthResponse` carrying an access
token. The DEX also carries the endpoint strings `partner/idtoken` and
`partner/idtokeninfo`, consistent with that token being issued by Grab's service.
The response is then encrypted with a key derived from the caller-supplied
`GRAB_SDK_PUBLIC_KEY` (`c$C0095c.apply`, which builds the `SecretKey` and returns
`new PartnerAuthResult(encryptedToken, ...)`).

**What it returns.** Yes, to whoever started it:
`a(List<AuthError>, PartnerAuthResult)` builds an `Intent`, puts
`GRAB_SDK_AUTHENTICATION_RESULT` (the serialised `PartnerAuthResult`) and, on
failure, `GRAB_SDK_ERROR` (the serialised `List<AuthError>`), then calls
`setResult(-1, intent)` and `finish()`. There is no caller check before the
result is handed over.

**Guard.** No permission, no caller identity check. The gate that matters is the
partner pair: the token is the server's response to `partnerAppId` plus
`partnerSignature`, and no local verification of the signature appears in the
decompiled classes. Whether a forged pair yields a token is decided by that
endpoint, which a static pass cannot settle.

**Verdict.** This component returns data to any caller that starts it, and the
data is an auth result encrypted to a public key the caller supplies. What a
caller without a registered partner's private key gets back is not established
here: the plaintext token only ever comes from the endpoint's response, and the
endpoint's validation of the pair is the missing check. Stated as an observation:
the activity itself performs no caller check and no local signature check.

## 4. `com.grab.pax.gcm.handlers.ExpressBackgroundNotificationReceiver`

**What it answers.** One intent filter: action
`com.grabtaxi.passenger.express.background.broadcast`, no category and no `<data>`.
`android:exported="true"` is declared. No permission, so any app can send the
broadcast.

**What it reads and where.** `onReceive(Context, Intent)` reads nothing from the
intent: no `getAction`, `getData`, `getExtras` or typed getter. It passes the
intent to `com.grab.pax.y.f.l.h.a(Intent)`, a static holder whose whole body is
`a = intent` on a `private static Intent a` field, so the last received broadcast
intent is retained in a process-wide static.

**What it does with them.** It builds a new, fixed intent -
`setData(Uri.parse("grab://open?screenType=EXPRESS"))`,
`setAction("android.intent.action.VIEW")`, flags `0x10000000`
(`FLAG_ACTIVITY_NEW_TASK`) - and calls `context.startActivity(intent)`.

**What it returns.** Nothing. No `setResult`, no callback, no `goAsync`.

**Guard.** None. Any app can trigger it, and the received intent is not inspected
before the fixed deep link is started.

**Verdict.** No data goes back to the caller and nothing from the intent is used.
The effect an unprivileged app can produce is that the app opens its own Express
screen. The static retention of the received intent is worth knowing about, but it
is a holder inside the app, not a channel to the sender.

## Summary

| component | reads | returns to caller | guard before use | verdict |
| --- | --- | --- | --- | --- |
| `DeepLinkActivity` | data URI; extra `actions.fulfillment.extra.ACTION_TOKEN`; query parameter `IS_INTERNAL_DEEPDROP` | no | none (manifest filter only) | routes deep links into internal screens; no data returned |
| `ChatActivity` | extras `booking_code` / `asad123`, `com.grab.pax.chat.EXTRA_RIDE`, `intent_action` | no | none | opens the user's own chat for a caller-supplied code; no data returned |
| `GrabAuthActivity` | extras `GRAB_SDK_PARTNER_APP_ID`, `GRAB_SDK_PARTNER_SIGNATURE`, `GRAB_SDK_PERMISSIONS`, `GRAB_SDK_PUBLIC_KEY` | yes, `setResult(-1, ...)` with `GRAB_SDK_AUTHENTICATION_RESULT` / `GRAB_SDK_ERROR` | none in the activity; the partner pair is the server's decision | returns an encrypted auth result to any caller; the missing check is the endpoint's validation of the partner pair |
| `ExpressBackgroundNotificationReceiver` | nothing | no | none | any app can make the app open its Express screen; no data returned |

A clean negative for the two components that read caller data and return nothing
is the useful half of this: the interesting question is not whether they answer an
intent, which they do, but whether anything comes back, which it does not.

What would settle the remaining question, and cannot be done offline: start
`GrabAuthActivity` from a test app with a made-up partner id, signature and public
key, and read what `GRAB_SDK_AUTHENTICATION_RESULT` and `GRAB_SDK_ERROR` contain.
That is a device run against a package in scope, and the program's rules on
instrumentation and modified builds apply to it.

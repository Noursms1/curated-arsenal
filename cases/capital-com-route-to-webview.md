# Does a deep-link parameter reach a WebView load?

Read 2026-12-23 from the store build of `com.capital.trading` 1.66.0 (sha256
635fc03b8f1018bf3c2b17df865c5500accef08c2b04426cd60e72a6eecb8c51) with
`data/scripts/dex_code.py`, whose full method table (151,390 methods with class, calls,
literals and fields) is the evidence behind every line below.

## The answer for the 197 deep links: no

Every deep link lands on `com.capital.trading.MainActivity` (see
`cases/capital-com-surface.json`). That activity's whole code is two methods:
`<init>` (4 units) and `onCreate` (32 units). `onCreate` reads the intent for one thing
only - the boolean extra `cdvStartInBackground` - then calls `moveTaskToBack` and
`loadUrl`. The URL it loads is not the intent's data and not a literal from the intent:
the only literal in the method is `cdvStartInBackground`. The start URL comes from the
Cordova configuration, which is what `CordovaActivity.onCreate` loads.

So a deep link opens the app and the app's own web layer routes it. Nothing in the native
code takes the URI and hands it to a WebView.

## Where a caller-supplied URL does reach a WebView

**Correction, 2026-12-23 01:25 EET.** The first version of this section said that ten
methods call `loadUrl` / `loadData` and that two of them load a URL taken from an Intent,
with `com.facebook.CustomTabActivity` named as one of the two. Both statements are wrong
against the method table. The wrong version stays here, struck through, and the measured
version follows it:

> ~~Ten methods in the app and its bundled libraries call `loadUrl` / `loadData`. Two of
> them load a URL that comes from an Intent: `com.facebook.CustomTabActivity` - exported,
> no permission, one VIEW filter - and
> `saschpe/android/customtabs/WebViewActivity.onCreate` (77 units).~~

The measured version, from the same table. The predicate is a method whose `calls` list
carries `loadUrl`, `loadData` or `loadDataWithBaseURL`; the table is the one
`data/scripts/dex_code.py` writes for this build, so the count can be recomputed from the
table rather than believed from this page.

| what | count |
| --- | --- |
| methods that call a WebView load | 56 |
| classes those methods live in | 42 |
| of those, methods that also read the Intent (`getDataString`, `getStringExtra`, `getExtras`, `getBundleExtra`, `getParcelableExtra`, `getData`) | 5 |
| of those, methods that load a URL taken from the Intent | **1** |

The one is `saschpe/android/customtabs/WebViewActivity.onCreate` (77 units): `getIntent()`,
`getStringExtra` twice, then `WebView.loadUrl`. It is **not** exported - the manifest
audit's three exported activities are `com.capital.trading.MainActivity`,
`com.facebook.CustomTabActivity` and `androidx.biometric.DeviceCredentialHandlerActivity` -
so another app cannot reach it.

The other four that read an Intent do not load what they read. `MainActivity.onCreate`
takes `getExtras()` for `cdvStartInBackground` and loads the Cordova start URL;
`InAppBrowser$7.run` and `InAppBrowser$InAppBrowserClient.shouldOverrideUrlLoading` read
their own options; `com.google.android.gms.ads.internal.zzas.zza` is the ads SDK.

### What `com.facebook.CustomTabActivity` actually does

It has five methods, and none of them loads anything:

| method | units | what it calls |
| --- | --- | --- |
| `<clinit>` | 27 | builds the action strings `...action_customTabRedirect` and `...action_destroy` |
| `<init>` | 4 | `Activity.<init>` |
| `onCreate` | 41 | `getIntent().getDataString()` -> `putExtra(CustomTabMainActivity.EXTRA_URL)` -> `addFlags` -> `startActivityForResult(CustomTabMainActivity)` |
| `onActivityResult` | 59 | `getDataString()` -> `putExtra(EXTRA_URL)` -> local broadcast `CUSTOM_TAB_REDIRECT_ACTION` |
| `onDestroy` | 19 | unregisters the local receiver |

`CustomTabMainActivity` is not exported. Its `onCreate` (157 units) reads `extra_action`,
`extra_params`, `extra_chrome_package` and `extra_targetApp`, builds a `CustomTab` (or an
`InstagramCustomTab`) and calls `openCustomTab`. `CustomTab.openCustomTab` (48 units)
builds a `CustomTabsIntent`, `setPackage`s it to a Chrome package and calls `launchUrl`
with the URI `CustomTab$Companion.getURIForAction(action)` returns - literals `action`
and `/dialog/`, calls `ServerProtocol.getDialogAuthority` and
`FacebookSdk.getGraphApiVersion`, composed by `Utility.buildUri`. The action string is
appended into that path; the host is the dialog authority, so a caller cannot change it.

So the caller's URI is carried as an extra into a non-exported activity and echoed back
through a process-local broadcast. The URL that opens is Facebook's dialog URL, and it
opens in Chrome, in another app. Nothing of the caller's reaches a WebView in the trading
app.

## What that leaves, stated without inflation

No exported component loads a caller-chosen URL anywhere in the trading app. The exported
Facebook shim's whole effect is "Chrome opens a Facebook dialog URL", which is not a trust
boundary here: no app data, no privileged action, no state change, and a custom tab
carries the browser's session rather than the app's WebView state.

What is left is not a native path. The app is a Cordova/Angular shell - `assets/www` holds
2,990 entries, 768 of them JS, HTML or JSON - and every one of the 197 deep links lands on
`MainActivity`, whose `onCreate` hands the URL to the web layer. The routing lives in the
JS: `universalLinks.subscribe` -> `defineDeepLinkExtractor` per selector ->
`processDeepLink` -> the trading deep-linking provider, which is constructed with
`tradingService`, `accountingService`, `marketDataService`, `backendConnector`,
`userManagementService` and the notification provider. That is the only remaining place an
attacker-chosen URL reaches app logic, and it is where the next reading goes. The emulator
probe that follows therefore drives `MainActivity` with a crafted link, not the shim: the
shim's premise is gone.

Recorded and closed on the way: `com.facebook.FacebookContentProvider` is exported with no
permission and its `openFile` (65 units) has no `getCallingPackage` or signature check. The
path is split, must be exactly two parts, `..` is refused, the first part must parse as a
UUID, and the file comes from `NativeAppCallAttachmentStore`. Reaching a file needs a known
callId UUID, so it is not a finding; it is written down so the next reader does not open it
twice.

## The Trustly chain, for the record

`TrustlyActivity.onCreate` reads `TrustlyActivity.URL_MESSAGE` from an Intent and loads it
in `TrustlyWebView`, which has JavaScript enabled and carries `TrustlyJavascriptInterface`
(`isPackageInstalledAndEnabled`, `handleTrustlyEvent`, `openURLScheme`). That activity is
not exported, and the only caller of `Trust.startTrustlyFlow` is the SDK's own synthetic
accessor with `Trust.<init>` having no caller in the DEX at all - it is loaded
reflectively by the Cordova plugin layer. So the URL comes from the app's own JavaScript,
not from another app. Recorded here so the next reader does not re-walk it.

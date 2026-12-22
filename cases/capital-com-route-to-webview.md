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

Ten methods in the app and its bundled libraries call `loadUrl` / `loadData`. Two of them
load a URL that comes from an Intent:

- `com.facebook.CustomTabActivity` - exported, no permission, one VIEW filter. It is
  Facebook's SDK shim whose purpose is to open the caller's URI in a custom tab. Any app
  on the device can start it with any URL.
- `saschpe/android/customtabs/WebViewActivity.onCreate` (77 units) - `getIntent()`,
  `getStringExtra` twice, then `WebView.loadUrl`. This one is **not** exported: it is not
  among the three exported activities in the manifest audit, so another app cannot reach
  it directly.

The rest are the app's own Cordova layer (`InAppBrowser`, `InAppChromeClient`,
`IonicWebViewEngine`), driven by the app's JavaScript rather than by another app.

## What that leaves, stated without inflation

One exported component opens a caller-chosen URL in a web view inside the Capital.com app:
the Facebook custom-tab shim. The impact that could be demonstrated is presentation - an
attacker app makes the trading app show a page it chose, in the trading app's own window -
and a custom tab carries the browser's session, not the app's WebView state. There is no
read of app data and no privileged action behind it on this evidence.

That is a candidate to evaluate, not a finding. The program pays for a demonstrated
impact across a trust boundary, and "the app will display a page you asked it to display"
has to be shown to be more than that before it is worth a sentence. The honest next test
is whether the shim can be made to load a `javascript:` or `intent:` URI, or a URL that
reaches an app-owned origin with the app's own cookies - and that test belongs on the
emulator with the harness, not in a reading of the DEX.

## The Trustly chain, for the record

`TrustlyActivity.onCreate` reads `TrustlyActivity.URL_MESSAGE` from an Intent and loads it
in `TrustlyWebView`, which has JavaScript enabled and carries `TrustlyJavascriptInterface`
(`isPackageInstalledAndEnabled`, `handleTrustlyEvent`, `openURLScheme`). That activity is
not exported, and the only caller of `Trust.startTrustlyFlow` is the SDK's own synthetic
accessor with `Trust.<init>` having no caller in the DEX at all - it is loaded
reflectively by the Cordova plugin layer. So the URL comes from the app's own JavaScript,
not from another app. Recorded here so the next reader does not re-walk it.

# A link can make the app log in with a token the link carries

Read 2026-12-23 from the store build of `com.capital.trading` 1.66.0 (sha256
`635fc03b8f1018bf3c2b17df865c5500accef08c2b04426cd60e72a6eecb8c51`), in the app's own web
layer: `assets/www/main.3d04e8b54f1ffcfc.js`, 1,311,491 bytes, sha256
`76bc32ca9e010661f386aae3745bd3790bd5d14643332e2f4249b2a0c1817d4f`. Every line below is a
quotation from that file or from the APK's manifest, with the string to search for, so the
next reader can land on the same place without the offsets.

This is a code path, not a finding. What it does and does not establish is at the bottom.

## Correction, 2026-12-23 01:50 EET: the delivery I named does not work

The first version of this page said a composed Firebase dynamic link would carry the inner
link to the router, because the handler passes the plugin's `deepLink` string on without
checking it. That is true of the handler and false of the router: `MessagesDeepLinksProcessor`
has its own extractor list - thirty entries, `idVerificationFailed`, `fundAccount`,
`depositSuccessful`, `truelayer*`, and so on - and `ott` is not in it, so
`getDeepLinkExtractorDefinition` never returns the one-time-token extractor for a link that
arrives that way.

The native configuration rules out the other obvious carrier as well. The app's Cordova
config (`res/Wn.xml`) declares host `capital.com` with 193 paths, each with the event the
plugin fires for it, and **no path is `/ott`**. Host `capitalcom.onelink.me` is declared
with path `*` mapped to `appsflyerDeepLink`, and `DOMAIN_URI_PREFIX` is
`https://capitaltrading.page.link/`.

So of the three carriers the manifest allows, two are now closed by the app's own
configuration, and the `/ott` extractor is registered only in the provider that matches on
pathname for URLs it is handed directly (`TradingCustomDeepLinksMobileProvider`) and, with
the named selector `ott`, in the universal-links provider - which fires only for the paths
the native config lists.

| carrier the manifest allows | what it would have to carry | status | what closed it, or what is left |
| --- | --- | --- | --- |
| `https://capitaltrading.page.link/...` (pathPrefix `/`) | the plugin's `deepLink` string, routed by `MessagesDeepLinksProcessor` | **closed** | that processor's own extractor list has thirty entries and no `ott`, so the pathname match never returns the one-time-token extractor; and run 51204869951 on the proven build delivered exactly this carrier to `MainActivity`, which opened on its ordinary onboarding screen and did nothing - no login screen, no spinner, no error (`after-link.png` in the run's artifact) |
| `https://capital.com/<path>` (195 explicit entries) | a native universal-links event | **closed** | `res/Wn.xml` declares 193 paths for `capital.com` with the event each fires, and none of them is `/ott`, so the plugin never fires for it |
| `https://capitalcom.onelink.me/...` (path `*`, event `appsflyerDeepLink`) | the AppsFlyer conversion data's `af_dp`, which `initSdk` passes to `processDeferredLink` -> `processUrl` -> the pathname match that does include `/ott` | **open** | whether a caller can set `af_dp` through a OneLink click URL is an AppsFlyer configuration question; it needs their documentation, and a run with the network up if the documentation says it is reachable |

What is left is the AppsFlyer deferred-link path: `initSdk` reads `af_dp` from the
conversion data and calls `processDeferredLink`, which calls `processUrl`, which is the
pathname match that does include `/ott`. Whether a caller can set `af_dp` through a
OneLink click URL is an AppsFlyer configuration question, and testing it needs the app to
talk to AppsFlyer - which the offline probe forbids and which is one request to a third
party that has not been made.

Until that is answered, this is a login path with no established way to reach it. It is
not a finding, and the honest status is the same three unknowns as before with the first
one now carrying evidence against two of its three candidate carriers.

## The path, in the order the app takes it

1. **The manifest claims a whole host.** `com.capital.trading.MainActivity` declares 196
   data entries. 195 are `https`, one is `http`. On `capital.com` every one of them names a
   path or a path pattern explicitly (`/addAccount`, `/trading/resetPassword`,
   `/.*-aktienkurs`, ...), and `/ott` is **not** among them. On `capitaltrading.page.link`
   the filter is `pathPrefix="/"` for both schemes, so any path on that host opens the app.

2. **A dynamic link is handed to the deep-link router.** In `main.js`, class
   `FirebaseDynamicLinksProvider`, `init()`:

   ```
   cordova.plugins.firebase.dynamiclinks.getDynamicLink().then(t=>{this.dynamicLinkProcessor("getDynamicLink",t,R.ZF.OPENED)})
   cordova.plugins.firebase.dynamiclinks.onDynamicLink(t=>{...this.dynamicLinkProcessor("onDynamicLink",t,R.ZF.NOT_OPENED)})
   dynamicLinkProcessor(t,e,i){e&&e.deepLink&&(...this.messagesDeeplinksProcessor.onLink(e.deepLink,R.uU.DYNAMIC_LINKS,i))}
   ```

   The plugin's `deepLink` string is what the router receives. Nothing here checks the host
   or the scheme of that string.

3. **The router matches on the pathname alone.** `MessagesDeepLinksProcessor.onLink` calls
   `extractDeepLink(url)`, which calls `getDeepLinkExtractorDefinition(url)`:
   `let g; try{g=new URL(p).pathname}` then walks every registered definition comparing
   `trimSlash(selector)` and `trimSlash(partiallyMatchSelectors[i])` against that pathname.

4. **`/ott` is registered.** `TradingCustomDeepLinksMobileProvider.defineDeepLinkExtractors()`
   registers 34 extractors, one of them
   `this.defineDeepLinkExtractor(void 0,ue.aG,["/ott"])`.

5. **The extractor turns the query string into an event.** Module `35802`, function `te`:

   ```
   function te(j){return{event:m.s.ONE_TIME_TOKEN,payload:{token:j.t}}}
   ```

   `j` is the parsed query string, so the token is the URL's `t` parameter.

6. **Startup dispatches it, logged out, with no other condition.** In the startup handler's
   switch: `case P.s.ONE_TIME_TOKEN:this.onOneTimeToken(t)`. And:

   ```
   onOneTimeToken(t){const e=t;this.userManagementService.isLoggedIn()||this.backendConnector.connect().then(()=>{this.userManagementService.loginWithOneTimeToken(e.payload.token)})}
   ```

   No screen, no confirmation, no user tap. The only guard is "not already logged in".

7. **The token goes to the authentication endpoint.** `loginWithOneTimeToken(t){return
   this.getCommandFactory().getOneTimeTokenLoginCommand(t).execute()}`, and the command
   sends `LOGIN_WITH_ONE_TIME_TOKEN` (502) with `{token:this.token,wasLoggedIn:!1,isLoggingIn:!0}`.

So a URL whose pathname is `/ott` and whose query carries `t=<token>` makes a logged-out app
authenticate with that token, silently, as soon as the deep link is delivered.

## The URL shape that would carry it

```
https://capitaltrading.page.link/?link=https%3A%2F%2Fcapital.com%2Fott%3Ft%3D<token>&apn=com.capital.trading
```

The host is the one the manifest claims in full; the `link` parameter is the deep link the
app routes on. Whether the device's Firebase Dynamic Links SDK returns an
attacker-composed long-form URL's `link` value as `deepLink` is the first thing the emulator
has to answer, and it is not answered here.

## What this establishes, and what it does not

Established by the code above: when the app is logged out and a deep link with pathname
`/ott` reaches its router, the app submits the link's `t` parameter to the login endpoint
with no user interaction.

Not established, and each one decides whether this is a reportable bug:

- that an attacker can get such a deep link delivered (the FDL step above, on a device);
- that a one-time token minted for the attacker's own account is accepted when it arrives
  on someone else's device - device or IP binding, single use, and expiry are the backend's
  business and are not visible in this bundle;
- that the attacker can obtain a valid token at all. The flow exists in the product (a
  web-to-app login link); producing one needs an account, which is the operator's own
  account and nobody else's.

If all three hold, the impact is a login that the victim did not ask for and cannot see:
their session becomes the attacker's account, and everything they do next - a deposit, a
bank link through TrueLayer, card details, personal details - happens inside an account the
attacker controls. That is the shape a program pays for; it is also the shape that must be
shown, not argued.

## The next test, and what it needs

On the emulator, with the store build installed and the zero-permission harness as the
caller: send the intent for the URL above with a synthetic token, and record what the app
does. A synthetic token cannot log anyone in, so what that run can show is the mechanism -
the app taking the token out of a link and sending it to the login endpoint, with no screen
in between. The end-to-end version needs a token minted for the operator's own account, and
therefore an account.

The probe is `scripts/capital_ott_probe.sh`, run by `.github/workflows/capital-ott-probe.yml`,
which is its own workflow file so running it cannot start the Grab jobs. It sends the
carrier link once, from the harness, with the network cut and the cut proved first, and it
reads the answer out of the app's own log lines: `FirebaseDynamicLinks` for the link being
handed to the router, `processLoginDeepLink` for the startup dispatch, and
`OneTimeTokenLoginACmd` for the command that carries the token to the login endpoint. Its
verdict is `reached`, or `cannot_determine` with the reason it could not see the app's
internals, and it says which markers it looked for either way.

## What the run showed

`scripts/capital_ott_probe.sh` sent the composed carrier once, from the
zero-permission harness, with egress cut and the cut proved first. Run 51204869951 on
the proven build (`cb84779`):

- both packages installed; the target reported `versionCode=5636249 minSdk=22
  targetSdk=32`;
- the intent arrived as `android.intent.action.VIEW` with data
  `https://capitaltrading.page.link/?link=https%3A%2F%2Fcapital.com%2Fott%3Ft%3Dprobe-0000-0000-0000-000000000000&apn=com.capital.trading`;
- `outcome: started`, and `foreground_after` / `foreground_after_2s` both
  `com.capital.trading/.MainActivity`, alive after, no crash;
- logcat held 400 lines and **none from the app**: a release build's WebView does not
  write to logcat, so the routing decision is not readable there;
- the screenshot taken after the send shows the app's ordinary onboarding screen - the
  wordmark, "One app. 4000+ markets.", the Google/Facebook/Apple buttons, "Continue with
  Email", "Already have an account? Log in". No login screen, no spinner, no error.

The probe's own verdict is `cannot_determine`, and that is the honest label for it: a
screenshot shows a state, not a decision. The conclusion that this carrier is closed
rests on three things together - the router's extractor list, the native path list, and
this run where the app opened and did nothing.

## What the af_dp run needs before it can be composed

A OneLink long URL is `https://{subdomain}.onelink.me/{templateId}?{parameters}`. The
app carries the subdomain in its own config (`capitalcom.onelink.me`, in `res/Wn.xml`)
but **not** the template id: the string `onelink` does not appear anywhere in the
JavaScript bundle, and the DEX literals carry only the AppsFlyer SDK's own internals
(`onelinkScheme`, `onelinkDomain`, `onelinkVersion`, and the 6.8.2 version strings).
There is no template id in the APK to read.

So the run needs one real Capital.com OneLink from outside the app - any campaign or
referral link of theirs is enough, because the template id is the first path segment.
That is a copy of a link from one of their emails, not a credential, and it is the one
thing standing between this page and an executable test.

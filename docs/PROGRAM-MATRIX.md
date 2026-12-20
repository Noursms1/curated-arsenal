# The program matrix: is there a real, permitted test target?

**The criterion:** a program is testable only when a real, permitted test target
exists and a door has been worked. Two questions, two inputs: the structured scope
answers whether a target exists, and the policy answers whether the program permits
the run. Reading the policy prose for the first question is what made 55 programs
look unknown when every one of them publishes submit-enabled assets.

## The count, reconciled

84 classified, 66 `allowed`, **65 worked** (66 minus the excluded `fetlife`).
The working figure of 72 has no derivation in the data; it is the site's canonical
**tool** count, which is where it came from.

## Verdicts across the 65

| verdict | count | meaning |
| --- | --- | --- |
| **testable** | 2 | access obtained and a markable object exists |
| **conditional** | 5 | access obtained, the object blocked by a named thing |
| **target_known** | 55 | a real permitted target exists, no door worked yet |
| **not testable** | 3 | the target cannot exist for us |
| **unknown** | 0 | no target published and no provision in the policy |

## The testable two

| program | test target | basis |
| --- | --- | --- |
| **affirm** | a one-time virtual card and, if reachable, a loan in the sandbox | two-account test run 2026-12-20: card object clean negative; loan object not reached |
| **superhuman** | a document in Superhuman Docs, owned by A and marked | two-account test run 2026-12-20: owner saw the marker, B and anonymous refused (clean negative) |

## The five conditional

| program | blocked by | evidence |
| --- | --- | --- |
| **bumble** | yes, but only in the mobile apps; the web interface is explicitly limited | policy read 2026-12-20; no mobile surface in this environment |
| **creditkarma** | yes - the accounts are the objects | policy requires a sentence permitting the two provided accounts to be pointed at each other; absent (2026-12-2 |
| **gitlab** | not obtainable - project, snippet and token creation all failed to land | account created and onboarded 2026-12-20; three create surfaces no-op, cause unexplained |
| **hyatt** | no - no markable object without a payment card | accounts created 2026-12-20; rate list advertised no no-deposit rate; guarantee step not reached |
| **omise** | yes, if signup ever opens | signup under maintenance on every attempt 2026-12-20, then a hanging page |

## The 55 with a target and no door

| program | submit-enabled assets | largest families |
| --- | --- | --- |
| acronis | 21 | DOWNLOADABLE_EXECUTABLES 7, WILDCARD 5, APPLE_STORE_APP_ID 3 |
| airbnb | 26 | URL 19, WILDCARD 4, OTHER 1 |
| automattic | 30 | URL 18, OTHER 6, WILDCARD 2 |
| bitmex | 4 | URL 2, WILDCARD 1, OTHER 1 |
| chaturbate | 9 | WILDCARD 5, URL 4 |
| clear | 17 | URL 14, OTHER_APK 1, OTHER_IPA 1 |
| coinbase | 16 | SOURCE_CODE 4, OTHER 3, URL 2 |
| crowdstrike | 20 | WILDCARD 9, URL 8, OTHER 1 |
| crypto | 24 | URL 16, WILDCARD 2, API 2 |
| databricks | 9 | URL 5, OTHER 3, WILDCARD 1 |
| discourse | 2 | URL 1, SOURCE_CODE 1 |
| dyson | 66 | URL 61, OTHER 2, APPLE_STORE_APP_ID 1 |
| early_warning | 17 | URL 12, WILDCARD 5 |
| elastic | 34 | WILDCARD 31, OTHER 3 |
| epicgames | 86 | URL 66, DOWNLOADABLE_EXECUTABLES 8, OTHER 6 |
| eternal | 34 | WILDCARD 13, URL 6, OTHER 6 |
| exness | 14 | URL 8, OTHER 3, APPLE_STORE_APP_ID 2 |
| files | 10 | URL 4, OTHER 3, DOWNLOADABLE_EXECUTABLES 3 |
| flickr | 5 | URL 2, WILDCARD 1, APPLE_STORE_APP_ID 1 |
| flipkart | 10 | URL 8, GOOGLE_PLAY_APP_ID 1, APPLE_STORE_APP_ID 1 |
| fronthq | 6 | URL 2, DOWNLOADABLE_EXECUTABLES 2, APPLE_STORE_APP_ID 1 |
| goldmansachs | 38 | URL 21, OTHER 7, APPLE_STORE_APP_ID 5 |
| goodrx | 4 | URL 2, APPLE_STORE_APP_ID 1, GOOGLE_PLAY_APP_ID 1 |
| grab | 32 | WILDCARD 9, URL 9, GOOGLE_PLAY_APP_ID 6 |
| greenhouse | 12 | URL 9, OTHER 3 |
| instacart | 10 | URL 5, WILDCARD 2, GOOGLE_PLAY_APP_ID 1 |
| kiwicom | 9 | URL 5, WILDCARD 2, GOOGLE_PLAY_APP_ID 1 |
| linkedin | 5 | URL 3, APPLE_STORE_APP_ID 1, GOOGLE_PLAY_APP_ID 1 |
| logitech | 86 | URL 33, WILDCARD 25, DOWNLOADABLE_EXECUTABLES 9 |
| lyst | 7 | WILDCARD 3, URL 2, APPLE_STORE_APP_ID 1 |
| marriott | 59 | URL 50, WILDCARD 8, APPLE_STORE_APP_ID 1 |
| moneybird | 4 | URL 2, APPLE_STORE_APP_ID 1, GOOGLE_PLAY_APP_ID 1 |
| pingidentity | 10 | URL 6, WILDCARD 4 |
| pixiv | 18 | URL 17, WILDCARD 1 |
| portswigger | 10 | URL 7, DOWNLOADABLE_EXECUTABLES 2, OTHER 1 |
| quora | 4 | WILDCARD 1, APPLE_STORE_APP_ID 1, GOOGLE_PLAY_APP_ID 1 |
| remitly | 73 | URL 67, WILDCARD 2, API 2 |
| ridewithvia | 13 | URL 5, APPLE_STORE_APP_ID 4, GOOGLE_PLAY_APP_ID 4 |
| roblox | 7 | DOWNLOADABLE_EXECUTABLES 3, WILDCARD 3, URL 1 |
| rockstargames | 9 | URL 8, DOWNLOADABLE_EXECUTABLES 1 |
| s-pankki | 8 | URL 6, APPLE_STORE_APP_ID 1, GOOGLE_PLAY_APP_ID 1 |
| scopely | 24 | GOOGLE_PLAY_APP_ID 11, APPLE_STORE_APP_ID 7, WILDCARD 3 |
| semrush | 9 | WILDCARD 4, URL 3, OTHER 2 |
| shopify | 24 | URL 10, WILDCARD 7, OTHER 6 |
| slack | 19 | URL 12, APPLE_STORE_APP_ID 3, SOURCE_CODE 1 |
| snapchat | 40 | URL 31, OTHER 3, APPLE_STORE_APP_ID 2 |
| spacexsi | 32 | URL 15, WILDCARD 6, APPLE_STORE_APP_ID 4 |
| spotify | 45 | OTHER 13, WILDCARD 10, SOURCE_CODE 6 |
| starbucks | 10 | URL 6, OTHER 2, APPLE_STORE_APP_ID 1 |
| uber | 4 | OTHER 3, URL 1 |
| valve | 21 | URL 15, OTHER 2, APPLE_STORE_APP_ID 1 |
| wealthsimple | 6 | WILDCARD 2, APPLE_STORE_APP_ID 2, GOOGLE_PLAY_APP_ID 2 |
| wordpress | 23 | SOURCE_CODE 13, URL 6, WILDCARD 4 |
| xiaomi | 66 | WILDCARD 43, OTHER_APK 12, HARDWARE 8 |
| yelp | 8 | APPLE_STORE_APP_ID 3, WILDCARD 2, GOOGLE_PLAY_APP_ID 2 |

## What a `target_known` program still needs

A door. The asset list says where a run may go and that a report could be accepted
for it; it says nothing about whether an account can be created, whether a markable
object exists behind the login, or whether the program permits automated testing.
Each of those is a separate fact and each is recorded as it is established, never
assumed from the presence of an asset.

## The re-count: two gates per program, never collapsed

`target` comes from the structured scope. `policy` is the program's rule text as the
keyword reader reads it, and it is a **separate** gate: a program can have a target and
still be refused for automation. `automation` here means "no prohibition phrase was
found in the policy", which is not the same as "the program permits it" - the same
keyword reader counts 314 of 334 link-bearing lines as provisions, so its silence and
its permission are both weak readings. What it does say is where a door is worth
working.

| program | target known | assets (submit) | policy readable | automation | still missing |
| --- | --- | --- | --- | --- | --- |
| bumble | yes | 0 | yes | allowed | the named blocker |
| creditkarma | yes | 0 | yes | allowed | the named blocker |
| gitlab | yes | 0 | yes | allowed | the named blocker |
| hyatt | yes | 0 | yes | blocked | the named blocker |
| omise | yes | 0 | yes | allowed | the named blocker |
| cloudflare | no | 0 | yes | allowed | a target |
| ui | no | 0 | yes | allowed | a target |
| urbancompany | no | 0 | yes | blocked | a target |
| acronis | yes | 21 | yes | allowed | door work |
| airbnb | yes | 26 | yes | allowed | door work |
| automattic | yes | 30 | yes | allowed | door work |
| bitmex | yes | 4 | yes | allowed | door work |
| chaturbate | yes | 9 | yes | allowed | door work |
| clear | yes | 17 | yes | allowed | door work |
| coinbase | yes | 16 | yes | allowed | door work |
| crowdstrike | yes | 20 | yes | allowed | door work |
| crypto | yes | 24 | yes | allowed | door work |
| databricks | yes | 9 | yes | allowed | door work |
| discourse | yes | 2 | yes | allowed | door work |
| dyson | yes | 66 | yes | allowed | door work |
| early_warning | yes | 17 | yes | allowed | door work |
| elastic | yes | 34 | yes | allowed | door work |
| epicgames | yes | 86 | yes | allowed | door work |
| eternal | yes | 34 | yes | allowed | door work |
| exness | yes | 14 | yes | allowed | door work |
| files | yes | 10 | yes | allowed | door work |
| flickr | yes | 5 | yes | allowed | door work |
| flipkart | yes | 10 | yes | blocked | door work |
| fronthq | yes | 6 | yes | allowed | door work |
| goldmansachs | yes | 38 | yes | allowed | door work |
| goodrx | yes | 4 | yes | allowed | door work |
| grab | yes | 32 | yes | blocked | door work |
| greenhouse | yes | 12 | yes | allowed | door work |
| instacart | yes | 10 | yes | allowed | door work |
| kiwicom | yes | 9 | yes | allowed | door work |
| linkedin | yes | 5 | yes | allowed | door work |
| logitech | yes | 86 | yes | allowed | door work |
| lyst | yes | 7 | yes | allowed | door work |
| marriott | yes | 59 | yes | allowed | door work |
| moneybird | yes | 4 | yes | allowed | door work |
| pingidentity | yes | 10 | yes | allowed | door work |
| pixiv | yes | 18 | yes | allowed | door work |
| portswigger | yes | 10 | yes | allowed | door work |
| quora | yes | 4 | yes | allowed | door work |
| remitly | yes | 73 | yes | allowed | door work |
| ridewithvia | yes | 13 | yes | allowed | door work |
| roblox | yes | 7 | yes | allowed | door work |
| rockstargames | yes | 9 | yes | allowed | door work |
| s-pankki | yes | 8 | yes | allowed | door work |
| scopely | yes | 24 | yes | allowed | door work |
| semrush | yes | 9 | yes | allowed | door work |
| shopify | yes | 24 | yes | allowed | door work |
| slack | yes | 19 | yes | blocked | door work |
| snapchat | yes | 40 | yes | allowed | door work |
| spacexsi | yes | 32 | yes | allowed | door work |
| spotify | yes | 45 | yes | allowed | door work |
| starbucks | yes | 10 | yes | allowed | door work |
| uber | yes | 4 | yes | allowed | door work |
| valve | yes | 21 | yes | allowed | door work |
| wealthsimple | yes | 6 | yes | allowed | door work |
| wordpress | yes | 23 | yes | allowed | door work |
| xiaomi | yes | 66 | yes | blocked | door work |
| yelp | yes | 8 | yes | allowed | door work |
| affirm | yes | 0 | yes | allowed | nothing - tested |
| superhuman | yes | 0 | yes | allowed | nothing - tested |

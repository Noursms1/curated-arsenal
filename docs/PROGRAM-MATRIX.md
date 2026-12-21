# The program matrix: is there a real, permitted test target?

**The criterion:** a program is testable only when a real, permitted test target
exists and a door has been worked. Two questions, two inputs: the structured scope
answers whether a target exists, and the policy answers whether the program permits
the run. Reading the policy prose for the first question is what made 55 programs
look unknown when every one of them publishes submit-enabled assets.

## The count, reconciled

84 classified, 66 `allowed`, **65 worked** (66 minus the excluded `fetlife`).
The working figure of 72 that older notes quote is the site's canonical **tool** count at
`6f8b918`, not a program count, and it has no derivation in the data below; the registry
holds 84 live tools today (`docs/NUMBERS.md`). Neither number is a program number, and
neither is used in this table.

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
### The mention audit: what the reader used to count as a provision

Every line that mentions a test surface, resolved to a class with the quote that decided
it. `provisioned_target` is a place to test; `exclusion` is a place that is closed, even
when the wording looks like an invitation; `manual` is a line that reads both ways and is
not decided by a machine.

| class | lines |
| --- | --- |
| exclusion | 317 |
| provisioned_target | 17 |
| manual | 1 |

| program | class | the line |
| --- | --- | --- |
| affirm | provisioned_target | * **Web application** at https://sandbox.affirm.com/ |
| affirm | exclusion | ## Out of Scope Vulnerabilities |
| affirm | exclusion | When reporting vulnerabilities, please consider (1) attack scenario / exploitability, and (2) security impact of the bug. The foll |
| affirm | exclusion | * (mobile) Attacks that require physical access to or modification of the mobile device are not in scope. |
| affirm | provisioned_target | * Go to https://sandbox.affirm.com/, under “Sign Up”, enter the following information |
| affirm | provisioned_target | If you don't have a valid testing payment, you can use the following test payments. |
| superhuman | exclusion | - Use only the free plan — do not use fake payment data. |
| superhuman | exclusion | ## 🚫 Out of Scope |
| superhuman | exclusion | When reporting, please consider exploitability and impact. The following are **out of scope** or **non-qualifying** unless a clear |
| superhuman | exclusion | Duplicate reports (including known internal issues) will not be rewarded. |
| bumble | exclusion | Vulnerabilities are ranked based on **real-world impact**. Final severity and rewards are determined by the Bumble security team.  |
| bumble | exclusion | Reports that do not demonstrate scalable access to information not otherwise obtainable via normal app use are typically closed as |
| creditkarma | provisioned_target | - Please use the claim credentials feature in order to receive your test account. Please see |
| creditkarma | exclusion | #Out of scope vulnerabilities |
| creditkarma | exclusion | The following issues are considered out of scope: |
| creditkarma | exclusion | Note, we will accept reports on the following issues, but they are **not eligible for bounty** and will likely not be remediated i |
| gitlab | provisioned_target | **When testing on GitLab.com, your `@wearehackerone.com` address must be associated with the testing account.** If separate accoun |
| gitlab | exclusion | Testing on subdomains that are neither explicitly in scope nor out of scope isn't encouraged, but if you can find a vulnerability  |
| gitlab | exclusion | Below is a running table of known prompt injection vulnerabilities that are **out of scope** for the GitLab bug bounty program. Do |
| gitlab | exclusion | AI generated or assisted reports that include static code analysis without providing clear proof of exploitability and demonstrati |
| gitlab | exclusion | ## Out of scope |
| gitlab | exclusion | - Reports where an attacker can validate a guess will not be accepted. Examples include but are not limited to: |
| gitlab | exclusion | - Reports where an attacker can only disclose the ID of a private element will not be accepted |
| gitlab | exclusion | - Dangling DNS records on gitlabsandbox.net |
| gitlab | exclusion | - Takeover of S3 buckets, domains or subdomains that are used for testing or if the takeover don't have an impact on GitLab infras |
| gitlab | exclusion | - Metadata disclosure, enumeration, and information gathering issues are out of scope unless the researcher demonstrates a **priva |
| gitlab | exclusion | - **Out of scope examples:** |
| gitlab | exclusion | `Informative` or self-closed reports that are determined to be bugs or new [feature requests](https://handbook.gitlab.com/handbook |
| gitlab | exclusion | You are responsible for complying with any applicable laws. You are not eligible to participate in this program if you are current |
| hyatt | exclusion | ## Out of Scope |
| hyatt | exclusion | When reporting vulnerabilities, please consider (1) attack scenario / exploitability, and (2) security impact of the bug. **The fo |
| omise | exclusion | * When the report is closed as `N/A` or `Informative`, please read the explanation behind closing the |
| omise | exclusion | ### Vulnerabilities not eligible: |
| omise | exclusion | - *Presence of banner or version information*: Version information does not, by itself, expose the service to attacks - so we do n |
| omise | exclusion | * Issues related to software not under our control (such as external dependencies) are not eligible for a |
| omise | exclusion | ***NOTE***: Reports covering exclusions above may be closed as `Not Applicable` or `Duplicate` causing you to lose your hard earne |
| acronis | exclusion | * We do not assign CVE IDs for vulnerabilities in cloud services hosted on Acronis-operated infrastructure, because these are reme |
| airbnb | exclusion | * Out of Scope Vulnerabilities (no reward) |
| airbnb | exclusion | Please remember that reward decisions are up to the discretion of Airbnb. We do not reward duplicate reports. |
| airbnb | exclusion | # Out of Scope Vulnerabilities |

*The table above is the first 40 lines; the full list is produced by*
`program_matrix.classify_mention` *over every policy on disk.*

### The re-count, per program

Two gates, never collapsed: `target` from the structured scope, `automation` from the
policy. A program can have a target and still be refused.

| program | verdict | assets (submit-enabled) | policy readable | automation | missing |
| --- | --- | --- | --- | --- | --- |
| bumble | conditional |  | yes | allowed | its named blocker |
| creditkarma | conditional |  | yes | unstated | its named blocker |
| gitlab | conditional |  | yes | allowed | its named blocker |
| hyatt | conditional |  | yes | restricted | its named blocker |
| omise | conditional |  | yes | allowed | its named blocker |
| cloudflare | not_testable |  | yes | allowed | a target |
| ui | not_testable |  | yes | allowed | a target |
| urbancompany | not_testable |  | yes | restricted | a target |
| acronis | target_known | 21 | yes | allowed | a door |
| airbnb | target_known | 26 | yes | allowed | a door |
| automattic | target_known | 30 | yes | allowed | a door |
| bitmex | target_known | 4 | yes | unstated | a door |
| chaturbate | target_known | 9 | yes | allowed | a door |
| clear | target_known | 17 | yes | allowed | a door |
| coinbase | target_known | 16 | yes | allowed | a door |
| crowdstrike | target_known | 20 | yes | allowed | a door |
| crypto | target_known | 24 | yes | unstated | a door |
| databricks | target_known | 9 | yes | unstated | a door |
| discourse | target_known | 2 | yes | unstated | a door |
| dyson | target_known | 66 | yes | allowed | a door |
| early_warning | target_known | 17 | yes | allowed | a door |
| elastic | target_known | 34 | yes | allowed | a door |
| epicgames | target_known | 86 | yes | allowed | a door |
| eternal | target_known | 34 | yes | allowed | a door |
| exness | target_known | 14 | yes | allowed | a door |
| files | target_known | 10 | yes | allowed | a door |
| flickr | target_known | 5 | yes | unstated | a door |
| flipkart | target_known | 10 | yes | restricted | a door |
| fronthq | target_known | 6 | yes | allowed | a door |
| goldmansachs | target_known | 38 | yes | allowed | a door |
| goodrx | target_known | 4 | yes | allowed | a door |
| grab | target_known | 32 | yes | manual | a door |
| greenhouse | target_known | 12 | yes | allowed | a door |
| instacart | target_known | 10 | yes | allowed | a door |
| kiwicom | target_known | 9 | yes | allowed | a door |
| linkedin | target_known | 5 | yes | unstated | a door |
| logitech | target_known | 86 | yes | unstated | a door |
| lyst | target_known | 7 | yes | allowed | a door |
| marriott | target_known | 59 | yes | allowed | a door |
| moneybird | target_known | 4 | yes | unstated | a door |
| pingidentity | target_known | 10 | yes | unstated | a door |
| pixiv | target_known | 18 | yes | allowed | a door |
| portswigger | target_known | 10 | yes | allowed | a door |
| quora | target_known | 4 | yes | allowed | a door |
| remitly | target_known | 73 | yes | unstated | a door |
| ridewithvia | target_known | 13 | yes | allowed | a door |
| roblox | target_known | 7 | yes | allowed | a door |
| rockstargames | target_known | 9 | yes | allowed | a door |
| s-pankki | target_known | 8 | yes | allowed | a door |
| scopely | target_known | 24 | yes | allowed | a door |
| semrush | target_known | 9 | yes | allowed | a door |
| shopify | target_known | 24 | yes | unstated | a door |
| slack | target_known | 19 | yes | restricted | a door |
| snapchat | target_known | 40 | yes | allowed | a door |
| spacexsi | target_known | 32 | yes | allowed | a door |
| spotify | target_known | 45 | yes | allowed | a door |
| starbucks | target_known | 10 | yes | allowed | a door |
| uber | target_known | 4 | yes | allowed | a door |
| valve | target_known | 21 | yes | allowed | a door |
| wealthsimple | target_known | 6 | yes | allowed | a door |
| wordpress | target_known | 23 | yes | allowed | a door |
| xiaomi | target_known | 66 | yes | restricted | a door |
| yelp | target_known | 8 | yes | allowed | a door |
| affirm | testable |  | yes | allowed | nothing - tested |
| superhuman | testable |  | yes | allowed | nothing - tested |

# The program matrix: is there a real, permitted test target?

**The success criterion, and it decides every verdict here:** a program is not
testable because signup worked, or because it has an API. It is testable only when
a **real, permitted test target exists** - an object the researcher can own and
mark, reached through access the program permits. Two accounts and no object is not
a target. An API and no account is not a target. A shared account used by every
researcher cannot answer an isolation question, so it is not a target either.

## The count, reconciled

| number | what it is | evidence |
| --- | --- | --- |
| **84** | programs classified | `/tmp/h1_final.json`: 66 allowed, 8 conditional, 5 report-rule, 5 banned |
| **66** | programs classified `allowed` | the same file |
| **65** | programs actually worked | 66 minus `fetlife`, which is excluded from the list entirely and has no policy fetched |
| **72** | **no derivation exists in the data** | nothing in the classification, the policy set or the API dump produces 72; the figure should be retired rather than averaged |

So the working number is **65**, and it is derived rather than remembered:
84 classified - 18 not allowed (8 conditional + 5 report-rule + 5 banned) - 1 excluded
(`fetlife`) = 65. The 66 in the earlier baseline was the `allowed` count *including*
`fetlife`, which is why it read one high.

## Verdicts across the 65

| verdict | count | meaning |
| --- | --- | --- |
| **testable** | 2 | access obtained **and** a markable object exists |
| **conditional** | 5 | access obtained, object blocked by a named thing |
| **not testable** | 3 | the target cannot exist for us |
| **unknown** | 55 | no door worked, and the policy names no provision |

## The testable targets, ranked

Only two programs pass the criterion. They are ranked by what the test has already
produced, not by how promising the program looks.

| # | program | test target | two accounts | object | verdict basis |
| --- | --- | --- | --- | --- | --- |
| 1 | **affirm** | a one-time virtual card and, if reachable, a loan in the sandbox | yes - two sandbox accounts on reserved fictional numbers | yes - a card A created; B and anonymous both refused | two-account test run 2026-12-20: card object clean negative; loan object not reached |
| 2 | **superhuman** | a document in Superhuman Docs, owned by A and marked | yes - two plus-address accounts, both verified | yes - a doc A created; B and anonymous both refused | two-account test run 2026-12-20: owner saw the marker, B and anonymous refused (clean negative) |

## The three closest conditionals

These are the next candidates, and each is blocked by one named thing rather than by
a general difficulty.

| program | target | blocked by | evidence |
| --- | --- | --- | --- |
| **bumble** | a match or conversation in the Geneva staging app | yes, but only in the mobile apps; the web interface is explicitly limited | policy read 2026-12-20; no mobile surface in this environment |
| **creditkarma** | a consumer account object with the full feature set | yes - the accounts are the objects | policy requires a sentence permitting the two provided accounts to be pointed at each other; absent (2026-12-2 |
| **gitlab** | a project, issue or snippet owned by A | not obtainable - project, snippet and token creation all failed to land | account created and onboarded 2026-12-20; three create surfaces no-op, cause unexplained |
| **hyatt** | a reservation - but every route to one needs a card guarantee | no - no markable object without a payment card | accounts created 2026-12-20; rate list advertised no no-deposit rate; guarantee step not reached |
| **omise** | a charge or customer in test mode | yes, if signup ever opens | signup under maintenance on every attempt 2026-12-20, then a hanging page |

## The full matrix

| program | verdict | bounty | triage | phone wall | two accounts | object | source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| affirm | testable | yes | yes | yes, but the policy document | yes - two sandbox accounts on rese | yes - a card A created; B and anon | evidence |
| superhuman | testable | yes | yes | no | yes - two plus-address accounts, b | yes - a doc A created; B and anony | evidence |
| bumble | conditional | yes | yes | yes - phone logins, program- | yes - both provided by the program | yes, but only in the mobile apps;  | evidence |
| creditkarma | conditional | yes | yes | unknown | yes - provisioned by the claim-cre | yes - the accounts are the objects | evidence |
| gitlab | conditional | yes | yes | no | policy permits separate accounts v | not obtainable - project, snippet  | evidence |
| hyatt | conditional | yes | yes | no | yes - two memberships created per  | no - no markable object without a  | evidence |
| omise | conditional | yes | no | no | yes, in principle - anonymous test | yes, if signup ever opens | evidence |
| cloudflare | not_testable | yes | no | no | no - one account per base address | no | evidence |
| ui | not_testable | yes | yes | no | unknown - registration never compl | no | evidence |
| urbancompany | not_testable | yes | no | yes - the shared account is  | no - a single shared test account  | no for an isolation test | evidence |
| acronis | unknown | yes | no | * We assign a CVE ID only wh | unknown | unknown | none |
| airbnb | unknown | yes | no | Certain vulnerabilities with | unknown | unknown | none |
| automattic | unknown | yes | no | not stated | unknown | unknown | none |
| bitmex | unknown | yes | yes | not stated | unknown | unknown | none |
| chaturbate | unknown | yes | yes | not stated | unknown | unknown | none |
| clear | unknown | yes | yes | CLEAR's mission is to streng | unknown | unknown | none |
| coinbase | unknown | yes | yes | not stated | unknown | unknown | none |
| crowdstrike | unknown | yes | no | * Social engineering attempt | unknown | unknown | none |
| crypto | unknown | yes | no | not stated | unknown | unknown | none |
| databricks | unknown | yes | yes | not stated | unknown | unknown | none |
| discourse | unknown | yes | no | not stated | unknown | unknown | none |
| dyson | unknown | yes | yes | * We are aware that in some  | unknown | unknown | none |
| early_warning | unknown | yes | yes | This program is for the [Zel | unknown | unknown | none |
| elastic | unknown | yes | yes | not stated | unknown | unknown | none |
| epicgames | unknown | yes | yes | not stated | unknown | unknown | none |
| eternal | unknown | yes | no | The scope of issues is limit | unknown | unknown | none |
| exness | unknown | yes | no | A bug report must have the f | unknown | unknown | none |
| files | unknown | yes | no | * Phone number: `555-555-555 | unknown | unknown | none |
| flickr | unknown | yes | yes | not stated | unknown | unknown | none |
| flipkart | unknown | yes | yes | - Researchers having Indian  | unknown | unknown | none |
| fronthq | unknown | yes | yes | not stated | unknown | unknown | none |
| goldmansachs | unknown | yes | yes | # **Mobile apps guidance** | unknown | unknown | none |
| goodrx | unknown | yes | yes | GoodRx is America’s healthca | unknown | unknown | none |
| grab | unknown | yes | yes | not stated | unknown | unknown | none |
| greenhouse | unknown | yes | yes | * io.greenhouse.recruiting ( | unknown | unknown | none |
| instacart | unknown | yes | yes | * **Mobile** | unknown | unknown | none |
| kiwicom | unknown | yes | yes | not stated | unknown | unknown | none |
| linkedin | unknown | yes | yes | * Authentication flaws (webs | unknown | unknown | none |
| logitech | unknown | yes | yes | not stated | unknown | unknown | none |
| lyst | unknown | yes | yes | not stated | unknown | unknown | none |
| marriott | unknown | yes | yes | • Provide your IP address, t | unknown | unknown | none |
| moneybird | unknown | yes | no | not stated | unknown | unknown | none |
| pingidentity | unknown | yes | yes | not stated | unknown | unknown | none |
| pixiv | unknown | yes | yes | not stated | unknown | unknown | none |
| portswigger | unknown | yes | no | not stated | unknown | unknown | none |
| quora | unknown | yes | no | - Lack of binary protection  | unknown | unknown | none |
| remitly | unknown | yes | no | not stated | unknown | unknown | none |
| ridewithvia | unknown | yes | no | We are pleased to announce t | unknown | unknown | none |
| roblox | unknown | yes | yes | not stated | unknown | unknown | none |
| rockstargames | unknown | yes | yes | The current scope is limited | unknown | unknown | none |
| s-pankki | unknown | yes | yes | - Attacks requiring MITM or  | unknown | unknown | none |
| scopely | unknown | yes | yes | Welcome to Scopely's Bug Bou | unknown | unknown | none |
| semrush | unknown | yes | no | not stated | unknown | unknown | none |
| shopify | unknown | yes | no | not stated | unknown | unknown | none |
| slack | unknown | yes | no | not stated | unknown | unknown | none |
| snapchat | unknown | yes | no | Certain vulnerabilities with | unknown | unknown | none |
| spacexsi | unknown | yes | no | - Reports for vulnerabilitie | unknown | unknown | none |
| spotify | unknown | yes | yes | | Critical | Remote code exe | unknown | unknown | none |
| starbucks | unknown | yes | yes | + Lack of obfuscation in mob | unknown | unknown | none |
| uber | unknown | yes | yes | - Man-in-the-Middle attacks  | unknown | unknown | none |
| valve | unknown | yes | yes | * Steam mobile apps on iOS a | unknown | unknown | none |
| wealthsimple | unknown | yes | yes | not stated | unknown | unknown | none |
| wordpress | unknown | yes | no | *Please note that __WordPres | unknown | unknown | none |
| xiaomi | unknown | yes | no | * Mobile Vulnerabilities | unknown | unknown | none |
| yelp | unknown | yes | no | We’d love to have you muck a | unknown | unknown | none |

## What the unknown rows mean

`unknown` is not a soft verdict and it is not a placeholder for work in progress. It
means: no door has been worked on this program, **and** the policy text contains no
provision the matrix can read - no sandbox offered, no credentials provided, no test
account. A policy that merely uses the word "sandbox" in an exclusion ("most
vulnerabilities within our sandbox are out of scope") is not a provision, and counting
those as conditional would manufacture fifteen verdicts out of a word.


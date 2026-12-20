# Target types across the 65 programs

Read from the structured scope data (every asset row, with its type), not from the policy
prose. Source: the HackerOne structured scopes for the 66 `allowed` programs minus `fetlife`,
fetched 2026-12-20; 2,138 asset rows across the 65.

## The breakdown

| target type | programs (of 65) | asset rows | tools in the 72 that serve it | tools proven |
| --- | --- | --- | --- | --- |
| **web** (URL, WILDCARD) | **65** | 1,522 | 54 | 7 |
| **mobile** (Google Play, App Store, APK, IPA, TestFlight) | **46** | 218 | 0 | 0 |
| **other** (untyped assets) | 41 | 203 | 0 | 0 |
| **binary** (downloadable executables) | 15 | 77 | 6 (`malware`) | 0 |
| **source** (source code) | 14 | 64 | 4 (`secrets` also reads code) | 0 |
| **hardware** | 5 | 42 | 0 | 0 |
| **api** (typed API assets) | 4 | 6 | about 40 (the web families apply) | 7 |
| **network** (CIDR) | 2 | 3 | 6 (`network`) | 0 |
| **on-chain** (SMART_CONTRACT) | **1** | 2 | 8 (`chain`) | 0 |
| **ai model** | 1 | 1 | 0 | 0 |

Every one of the 65 has at least one web asset; four programs have only web assets.

### A caveat on "other"

The 203 `OTHER` rows are untyped by the platform: a mix of web hosts, apps and one-line catch-alls
("Any other Epic games owned asset not listed in the out of scope"). A keyword read of those rows
finds 3 that mention an API, 2 a wallet, 3 an Android app, 3 a desktop client, 1 iOS, 1 source.
So the type table is a floor for API and on-chain, not a ceiling - but it is the only count read
from typed data, and the ordering below uses it.

## The correction this produces

**Coinbase is not a Web3 target in the structured scope.** Its assets are web: `*.coinbase.com`,
`*.cbhq.net`, `*.base.app`, `status.*.coinbase.com`. There is no SMART_CONTRACT row for it. The
only program in the 65 with contract assets is **`crypto`** (Crypto.com), with two token links
(`etherscan.io/token/0xfe18...` and `explorer.cronos.org/token/0x2e53...`).

So the `chain` family has **one** target in this set, not a Web3 cohort. That does not make the
family worthless - it is the right set the moment a contract or wallet is in scope - but the
number that orders the work is the asset type, not the brand name.

The bigger uncovered number is **mobile: 46 programs, 0 tools**. It is not a gap this environment
can close: there is no mobile surface here (the same wall as the `bumble` note in
`docs/PROGRAM-MATRIX.md`). It is named so it stops looking like coverage.

## The order the numbers give

The rule: the type with the most programs and the weakest proven coverage goes first.

1. **web - 65 programs, 54 tools, 7 proven (13%).** The largest demand, and 47 of its own tools
   have never raised a finding proven with a pair. First.
2. **binary - 15 programs, 6 tools, 0 proven.** Real demand, no proof at all.
3. **source - 14 programs, 4 tools, 0 proven.** Cheap to control: a fixture, not a server.
4. **network - 2 programs, 6 tools, 0 proven.** Small demand.
5. **on-chain - 1 program, 8 tools, 0 proven.** Smallest demand here; fixed after the rest because
   a contract target is rare in this set, not because the family is off-mission.

Mobile (46 programs, 0 tools) is out of reach in this environment and is not ordered at all.

## Every program, by asset type

| program | web | api | on-chain | mobile | binary | hardware | source | network |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `acronis` | 9 | 0 | 0 | 5 | 7 | 0 | 0 | 0 |
| `affirm` | 2 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `airbnb` | 31 | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| `automattic` | 31 | 0 | 0 | 3 | 0 | 0 | 1 | 0 |
| `bitmex` | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `bumble` | 44 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| `chaturbate` | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `clear` | 18 | 1 | 0 | 2 | 0 | 0 | 0 | 0 |
| `cloudflare` | 23 | 0 | 0 | 0 | 0 | 0 | 17 | 0 |
| `coinbase` | 6 | 0 | 0 | 4 | 0 | 0 | 6 | 1 |
| `creditkarma` | 20 | 0 | 0 | 4 | 0 | 0 | 0 | 0 |
| `crowdstrike` | 19 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `crypto` | 18 | 2 | 2 | 4 | 0 | 0 | 4 | 0 |
| `databricks` | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `discourse` | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `dyson` | 93 | 0 | 0 | 2 | 0 | 1 | 0 | 0 |
| `early_warning` | 33 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `elastic` | 45 | 0 | 0 | 0 | 21 | 0 | 0 | 0 |
| `epicgames` | 159 | 0 | 0 | 4 | 10 | 0 | 1 | 0 |
| `eternal` | 33 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| `exness` | 9 | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| `files` | 7 | 0 | 0 | 0 | 3 | 0 | 0 | 0 |
| `flickr` | 19 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `flipkart` | 8 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `fronthq` | 2 | 0 | 0 | 2 | 2 | 0 | 0 | 0 |
| `gitlab` | 32 | 0 | 0 | 0 | 0 | 0 | 9 | 0 |
| `goldmansachs` | 38 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| `goodrx` | 5 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| `grab` | 19 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| `greenhouse` | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `hyatt` | 54 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| `instacart` | 18 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `kiwicom` | 30 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `linkedin` | 3 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `logitech` | 62 | 0 | 0 | 10 | 10 | 10 | 0 | 0 |
| `lyst` | 6 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `marriott` | 97 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `moneybird` | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `omise` | 6 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `pingidentity` | 26 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pixiv` | 21 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `portswigger` | 9 | 0 | 0 | 0 | 3 | 0 | 0 | 0 |
| `quora` | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `remitly` | 69 | 2 | 0 | 2 | 0 | 0 | 0 | 0 |
| `ridewithvia` | 11 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| `roblox` | 5 | 0 | 0 | 0 | 3 | 0 | 0 | 0 |
| `rockstargames` | 14 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| `s-pankki` | 6 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `scopely` | 7 | 0 | 0 | 18 | 0 | 0 | 0 | 0 |
| `semrush` | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `shopify` | 25 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `slack` | 15 | 0 | 0 | 6 | 1 | 0 | 1 | 0 |
| `snapchat` | 35 | 0 | 0 | 4 | 1 | 2 | 1 | 0 |
| `spacexsi` | 22 | 0 | 0 | 7 | 3 | 0 | 0 | 0 |
| `spotify` | 16 | 1 | 0 | 11 | 2 | 0 | 6 | 0 |
| `starbucks` | 11 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `superhuman` | 16 | 0 | 0 | 6 | 2 | 0 | 0 | 0 |
| `uber` | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ui` | 28 | 0 | 0 | 7 | 8 | 21 | 0 | 0 |
| `urbancompany` | 3 | 0 | 0 | 4 | 0 | 0 | 0 | 0 |
| `valve` | 21 | 0 | 0 | 2 | 0 | 0 | 1 | 0 |
| `wealthsimple` | 15 | 0 | 0 | 4 | 0 | 0 | 0 | 0 |
| `wordpress` | 15 | 0 | 0 | 2 | 0 | 0 | 14 | 0 |
| `xiaomi` | 43 | 0 | 0 | 12 | 0 | 8 | 0 | 0 |
| `yelp` | 10 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |

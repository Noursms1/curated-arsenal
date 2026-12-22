# APK Deep Link Map

Maps every deep link an APK declares and resolves who handles it: the URI, the component that receives it, whether an unprivileged app can reach that component, and the routing strings the DEX reveals for the scheme.

- **Group:** `apk_analysis`
- **Verified:** no network - reads one local file; nothing is installed or executed
- **Checked:** 2026-12-22 against the two builds in `tests/apk_pair_fixtures.py` and against Grab 5.81.0
- **Example:** `python apk_deeplink_map.py --apk sample.apk --json`
- **Merge state:** canonical

## What it was checked against

Two packages built in `tests/apk_pair_fixtures.py`. The manifest is text the builder wrote, the DEX is `re_fixtures.build_dex` with the strings the builder listed, so the links, the handlers, the export states and the guards are known before the tool runs:

1. **Ground truth.** `pair_v2` declares three links - `pair://open`, `pair://open/promo*` and `https://example.test/pay*` - and the test asserts all three, the component on each, the export basis, the browsable flag, the `autoVerify` flag and the path prefix. The routing assertion is exact: `screenType` is assigned `ALLSUBSCRIPTIONS`, `HELPCENTER` and `PAYMENTHISTORY` because the builder wrote those strings, `bookingCode` is a parameter the caller fills because the builder wrote `bookingCode=` with nothing after it, and `PAYMENTHISTORY` resolves to `Lcom/example/pair/PaymentHistoryActivity;` because that class is in the class table.
2. **The negative.** `no_deeplinks` is a package whose filters carry no `<data>` element at all, and it must report no links, no schemes and no findings while still reading the components. A tool that reports a link for every activity cannot pass both this and the case above.
3. **Declared versus drivable.** `pair_v1` declares the same `pair://open` link on a component with `android:exported="false"`. It must be reported with `reachable: false` and no finding, which is the difference between a link that exists and a link another app can send.

## What a reader receives

One record per link: the URI as a person reads it, the scheme, host, port, path, pathPrefix and pathPattern as declared, the receiving component with its kind, the effective export state and the basis it rested on (`explicit`, `filter_exported_before_target_31`, `no_filter_default_false`, and so on), the permission that guards it and whether the guard came from the component or the application, and the routing block:

- `templates` - the literals in the DEX string pool that start with the scheme, which are the links the app builds itself;
- `keys` - the query parameters those templates assign, with the values assigned to each, and `value_supplied_by_caller` for a parameter left empty for the sender to fill;
- `candidates` - upper-case literals in a DEX that builds a link for a custom scheme, reported separately because a value the app names is not a value the router is proven to accept;
- `screens` - classes whose names contain one of those values, with `assigned` or `candidate` as the basis.

`results.schemes` groups the links by scheme with their hosts and handlers, and `results.counts` carries the totals.

## Declared limits

Zero network requests, one local file, nothing executed. A string is attributed to the DEX that carries it and not to the component that uses it: that needs the instruction stream, which this tool does not read. A candidate value is a literal, not proof of routing. Sibling `<data>` elements inside one filter merge under Android's matching rules; this reports one link per element, which is how the manifest is written, rather than guessing the merged form. A manifest value written as a resource reference (`@string/...`) is reported unresolved, and an `<activity-alias>` reports the alias and its target, not the target's own filters. Custom schemes only get candidates: for an `https` link the path and query keys are the routing, and a constant in the pool says nothing about which page it maps to.

## Where it can mislead

A reachable link is not a vulnerability. It says another app can send this URI to this component; what the component does with it is runtime behaviour the manifest does not hold. A `reachable: false` link is not dead either: an exported component guarded by a permission can still be reached by a caller holding that permission. And the routing list is what the app names, not an inventory of what it accepts: a key the pool never mentions may still be read at runtime, and a value the pool carries may be rejected.

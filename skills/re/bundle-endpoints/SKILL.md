---
name: bundle-endpoints
capability: Recover the endpoints a compiled JavaScript bundle reaches, and which of them run
tool: bundle_extract
order: 1
proves: reachability by reference chain, then a control-path request on the host
why: The grab estate is 916 hostnames and its web assets are JavaScript bundles, so this is the capability with a live target in front of it. Nothing else in the layer has one today.
---

# Bundle endpoints

## What it answers

Which URLs and paths a bundle actually requests, which function each one is called
from, and whether a reference path from the module's own entry reaches that
function. A string in a bundle is a hypothesis; a string inside a function nothing
calls is text the application carries and never runs. This skill separates them and
shows the route it used.

It also reports two things that decide what to do next: whether the bundle names a
source map (then `sourcemap-recovery` is the better tool), and whether it builds its
strings in a table (then `string-table` is needed before the list can be called
complete).

## Preconditions

- One bundle file on disk, saved from an in-scope host by recon. This tool never
  fetches: fetching is a request, and a request is governed by the program's rules.
- The host is in the program's scope as the API returns it. A bundle from a mirror
  the scope does not name is a different target.
- No credentials and no network. The tool reads the file.

## Commands

```sh
python data/scripts/bundle_extract.py --bundle SAMPLE --json
python data/scripts/bundle_extract.py --bundle NEWER.js --diff OLDER.js --json
python data/scripts/bundle_extract.py --bundle SAMPLE
```

## The proving step

Two checks, and neither is a person reading the output.

1. **The chain, re-walked.** Every reported endpoint carries `chain`, the function
   names from module entry down to the call site, and `evidence.offset`, the byte
   offset of its literal. The control mutates the sample: a literal inside a
   function nothing references must be reported as unreachable, and the same
   literal becomes reachable the moment an exported function references it. A tool
   that pattern-matched strings instead of walking references cannot pass both
   halves.
2. **The request, on the host.** Reachable in a bundle is not reachable on the
   host. The last step is a request to the path, with a control path beside it, run
   by a registered tool under the program's scope and rate:

```sh
python data/scripts/surface_map.py --host https://TARGET --paths endpoints.txt --json
```

A path that answers where its control path does not is the proof. A path that
answers exactly like its control is a catch-all and proves nothing, which is the
failure mode `docs/HUNTING.md` records.

## The worked example

fixture: `re_fixtures.bundle("v1")` - built in `tests/re_fixtures.py`, four reachable endpoints, one literal behind a dead function, one URL inside a comment
command: `python data/scripts/bundle_extract.py --bundle SAMPLE --json`
check: `tests/test_bundle_extract.py::test_every_reported_endpoint_is_reachable_by_its_chain`

The sample is constructed, not downloaded: a bundle whose contents nobody wrote
cannot tell a tool that reads the file from one that prints a plausible answer.

## Refusal classes

- `not_a_local_file` - the argument is a URL, a bare host, a directory or a path that does not exist. Fetching is a request, not a file read.
- `not_javascript` - the file holds neither a brace nor a parenthesis, so it is not a bundle.
- `too_large` - over 64 MB, beyond one pass.
- `unreadable` - the file exists and could not be read.

An empty answer is not a refusal: a file with no string literal is reported as
`not_recovered` with the reason, never as a bundle with zero endpoints.

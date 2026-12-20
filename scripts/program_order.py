"""Order the 65 worked programs by what we could actually reach, with the numbers shown.

The ordering asked for is (bounty range x reachable surface x tool coverage). Two of
those three terms are in the API. The third is not: `engine/program_intel.py` records
`bounty_table_by_severity` under `NOT_EXPOSED`, so there is no payout field to read.
What the API does return is the policy body, and most programs state their amounts in
it. So a payout here is either

- `stated`: an amount read out of the policy text the API returned, with the sentence
  it came from, or
- `not_stated`: the policy names no amount, and no number is invented for it.

A program with no stated amount cannot be multiplied into a money ranking without
turning a gap into a zero. So it is ranked in a second list by reach alone, and the
first list holds only programs whose payout is stated. Both lists carry all three
numbers, so a reader can re-sort them.

Surface and coverage:

- surface = in-scope, submission-eligible assets of a type our HTTP tools can address
  (URL, WILDCARD, API). A source-code or app-store asset is real scope, but nothing in
  the arsenal fetches it.
- coverage = the tools that could act on at least one asset type the program has, taken
  from the per-type counts in `docs/TARGET-TYPES.md`. It is an upper bound: the
  families overlap (the API tools are a subset of the web tools), so the union counts a
  type once and does not add api's 40 on top of web's 54.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import hackerone_api  # noqa: E402

MATRIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "PROGRAM-MATRIX.md")
CACHE_DIR = "/tmp/program-order"

# docs/TARGET-TYPES.md, "tools in the 72 that serve it".
TOOLS_BY_FAMILY = {
    "web": 54,
    "api": 40,
    "network": 6,
    "on-chain": 8,
    "binary": 6,
    "source": 4,
    "mobile": 0,
    "hardware": 0,
    "other": 0,
    "ai model": 0,
}

FAMILY_OF_TYPE = {
    "URL": "web",
    "WILDCARD": "web",
    "API": "api",
    "CIDR": "network",
    "SMART_CONTRACT": "on-chain",
    "DOWNLOADABLE_EXECUTABLES": "binary",
    "SOURCE_CODE": "source",
    "GOOGLE_PLAY_APP_ID": "mobile",
    "APPLE_STORE_APP_ID": "mobile",
    "OTHER_APK": "mobile",
    "OTHER_IPA": "mobile",
    "TESTFLIGHT": "mobile",
    "HARDWARE": "hardware",
    "AI_MODEL": "ai model",
    "OTHER": "other",
}

# The families whose tools could act on an asset without a browser session or a device.
REACHABLE_FAMILIES = ("web", "api")

AMOUNT = re.compile(r"(?:US)?\$\s?([0-9][0-9,]{1,7})(?:\s*(?:-|\u2013|\u2014|to)\s*(?:US)?\$\s?([0-9][0-9,]{1,7}))?([kK])?")
# A sentence that ties an amount to a payout. Without one of these, an amount in a
# policy is usually something else: a leaderboard total, a bonus pool, a CTF flag.
PAYOUT_WORDS = ("critical", "high", "medium", "low", "severity", "bounty", "payout", "reward")
# Sentences that carry an amount but are not this program's bounty table. The
# superhuman policy states another program's leaderboard line and a CTF document id;
# reading either as its payout would be an estimate dressed as a fact.
NOT_A_PAYOUT = (
    "leaderboard", "paid out", "awarded", "across all", "to date", "in total", "total of",
    "upto $", "up to $", "ctf", "$flag", "flag", "document id", "average", "bonus pool",
    "charity",
)


def _sentence_around(text: str, index: int) -> str:
    """The line or sentence an amount sits in, so a reader can check the number.

    Table rows are one line each, and prose is one sentence each, so the wider of the
    two boundaries is the right one. An index with neither boundary before it starts at
    0 - `rfind` returns -1 there, and slicing from -1 would return the last character
    and make every decision read one stray symbol.
    """
    starts = [p for p in (text.rfind("\n", 0, index), text.rfind(". ", 0, index)) if p != -1]
    start = max(starts) + 1 if starts else 0
    ends = [p for p in (text.find("\n", index), text.find(". ", index)) if p != -1]
    end = min(ends) + 1 if ends else len(text)
    return " ".join(text[start:end].split())[:400]


def stated_payout(policy_text: str) -> Dict[str, Any]:
    """Amounts the policy itself ties to a payout, with the sentences they came from.

    Three states, never two: `stated` with amounts, `not_stated` because the policy
    names no amount, and `not_stated` because it names amounts that are not a payout
    (a leaderboard line, a bonus pool, a CTF hint). The last two are different
    findings and the record keeps them apart.
    """
    text = policy_text or ""
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    for match in AMOUNT.finditer(text):
        suffix = (match.group(3) or "").lower()
        if suffix in ("m", "b"):
            # A millions or billions figure in a policy is a program total, not what one
            # report pays. Counting it as a payout would put a seven-figure number in the
            # ranking that no single report could earn.
            rejected.append({
                "low": int(match.group(1).replace(",", "")),
                "high": int(match.group(1).replace(",", "")),
                "sentence": _sentence_around(text, match.start()),
                "rejected_because": "a total, not a per-report payout",
            })
            continue
        scale = 1000 if suffix == "k" else 1
        low = int(match.group(1).replace(",", "")) * scale
        high = int(match.group(2).replace(",", "")) * scale if match.group(2) else low
        sentence = _sentence_around(text, match.start())
        low_sentence = sentence.lower()
        entry = {"low": low, "high": high, "sentence": sentence}
        if any(marker in low_sentence for marker in NOT_A_PAYOUT):
            rejected.append(entry)
            continue
        if not any(word in low_sentence for word in PAYOUT_WORDS):
            rejected.append(entry)
            continue
        accepted.append(entry)
    if not accepted:
        reason = (
            "the policy text names amounts, but none of them is tied to a bounty statement"
            if rejected
            else "the policy text the API returned states no dollar amount"
        )
        return {
            "stated": False,
            "reason": reason,
            "min": None,
            "max": None,
            "amounts_seen": len(accepted) + len(rejected),
            "amounts_not_a_payout": len(rejected),
            "samples": [],
            "rejected_samples": rejected[:2],
        }
    severity_table = any(
        word in " ".join(a["sentence"] for a in accepted).lower()
        for word in ("critical", "high", "medium", "low", "severity")
    )
    return {
        "stated": True,
        "reason": "read from the policy text the API returned",
        "severity_table_near_amounts": severity_table,
        "min": min(a["low"] for a in accepted),
        "max": max(a["high"] for a in accepted),
        "amount_count": len(accepted),
        "amounts_not_a_payout": len(rejected),
        "samples": accepted[:3],
    }


def program_handles(matrix_path: str = MATRIX) -> List[str]:
    """The 65 worked handles, read from the matrix's own tables."""
    text = open(matrix_path, encoding="utf-8").read()
    skip = {"program", "verdict", "class", "exclusion", "provisioned_target", "manual"}
    handles: List[str] = []
    for line in text.splitlines():
        match = re.match(r"^\| ([a-z0-9][a-z0-9_.-]{1,40}) \| ", line)
        if not match:
            continue
        handle = match.group(1)
        if handle in skip or handle in handles:
            continue
        handles.append(handle)
    return handles


def coverage_for(families: List[str]) -> int:
    """Tools that could act on at least one family the program has.

    The union counts a family once. `api` is not added to `web`: the API tools are
    part of the web 54, and adding both would inflate a program that has both.
    """
    present = set(families)
    if "web" in present or "api" in present:
        total = TOOLS_BY_FAMILY["web"]
    else:
        total = 0
    for family in ("network", "on-chain", "binary", "source"):
        if family in present:
            total += TOOLS_BY_FAMILY[family]
    return total


def record_for(handle: str, username: str, token: str, *, use_cache: bool = True) -> Dict[str, Any]:
    os.makedirs(CACHE_DIR, exist_ok=True)
    cached_path = os.path.join(CACHE_DIR, handle + ".json")
    if use_cache and os.path.exists(cached_path):
        return json.load(open(cached_path, encoding="utf-8"))
    scope = hackerone_api.fetch_program_scope(handle, username, token)
    detail = hackerone_api.fetch_program_detail(handle, username, token)
    assets = list(scope.assets)
    by_family: Dict[str, int] = {}
    families: List[str] = []
    for asset in assets:
        info = scope.detail_for(asset.label)
        if info.get("eligible_for_submission") is False:
            continue
        family = FAMILY_OF_TYPE.get(str(info.get("type") or info.get("asset_type") or "").upper(), "other")
        by_family[family] = by_family.get(family, 0) + 1
        if family not in families:
            families.append(family)
    # Assets HackerOne lists that never became a matchable row (an app id, a source
    # repo) are counted by type, not dropped: they are scope we cannot fetch, and the
    # coverage figure has to know they exist.
    for asset_type, count in (getattr(scope, "other_assets", None) or {}).items():
        family = FAMILY_OF_TYPE.get(str(asset_type).upper(), "other")
        by_family[family] = by_family.get(family, 0) + int(count)
        if family not in families:
            families.append(family)
    surface = sum(by_family.get(f, 0) for f in REACHABLE_FAMILIES)
    policy = scope.policy or (detail or {}).get("policy") or ""
    record = {
        "handle": handle,
        "name": (detail or {}).get("name"),
        "offers_bounties": (detail or {}).get("offers_bounties"),
        "submission_state": (detail or {}).get("submission_state"),
        "policy_chars": len(policy),
        "assets_in_scope": len(assets),
        "assets_by_family": by_family,
        "surface": surface,
        "coverage": coverage_for(families),
        "payout": stated_payout(policy),
    }
    payout = record["payout"]
    record["product"] = (
        payout["max"] * surface * record["coverage"] if payout.get("stated") else None
    )
    record["reach_product"] = surface * record["coverage"]
    json.dump(record, open(cached_path, "w", encoding="utf-8"), indent=1)
    return record


def order(records: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    stated = [r for r in records if r["payout"].get("stated")]
    unstaked = [r for r in records if not r["payout"].get("stated")]
    stated.sort(key=lambda r: (-r["product"], r["handle"]))
    unstaked.sort(key=lambda r: (-r["reach_product"], r["handle"]))
    return {"stated_payout": stated, "payout_not_stated": unstaked}


def _money(value: Optional[int]) -> str:
    return "not stated" if value is None else "$%s" % format(value, ",")


def markdown(ordering: Dict[str, List[Dict[str, Any]]], fetched: int, failed: List[str]) -> str:
    lines: List[str] = []
    lines.append("")
    lines.append("## The order for the next pass")
    lines.append("")
    lines.append(
        "Read live from the HackerOne API on this pass: %d programs, %d whose scope could not be "
        "read. The order is payout x reachable surface x tool coverage, with all three terms in the "
        "row so it can be re-sorted by hand." % (fetched, len(failed))
    )
    lines.append("")
    lines.append(
        "**What the payout column is.** The API has no bounty-table field "
        "(`engine/program_intel.py`, `NOT_EXPOSED`). Each figure below is an amount the policy "
        "text states, and the sentence is kept in `/tmp/program-order/<handle>.json` under "
        "`payout.samples`. A program whose policy states no amount is in the second table and is "
        "not given a number, because a gap multiplied into a ranking becomes a zero."
    )
    lines.append("")
    records = ordering["stated_payout"] + ordering["payout_not_stated"]
    rejected = sum(int(r["payout"].get("amounts_not_a_payout") or 0) for r in records)
    seen = sum(int(r["payout"].get("amount_count") or 0) for r in records)
    lines.append(
        "%d programs state a payout in their policy text and %d do not. The extractor kept %d "
        "amounts and refused %d that sat in a sentence about something else (a leaderboard "
        "total, a CTF hint, a figure for another program)."
        % (len(ordering["stated_payout"]), len(ordering["payout_not_stated"]), seen, rejected)
    )
    lines.append("")
    lines.append("### With a payout stated in the policy")
    lines.append("")
    lines.append("| # | program | payout max | surface | coverage | product |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for index, record in enumerate(ordering["stated_payout"], 1):
        lines.append(
            "| %d | %s | %s | %d | %d | %s |"
            % (
                index,
                record["handle"],
                _money(record["payout"]["max"]),
                record["surface"],
                record["coverage"],
                format(record["product"], ","),
            )
        )
    if not ordering["stated_payout"]:
        lines.append("| - | none | - | - | - | - |")
    lines.append("")
    lines.append("### No amount in the policy: ordered by reach alone")
    lines.append("")
    lines.append("| # | program | surface | coverage | reach product | families in scope |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for index, record in enumerate(ordering["payout_not_stated"], 1):
        families = ", ".join(
            "%s %d" % (name, count) for name, count in sorted(record["assets_by_family"].items())
        )
        lines.append(
            "| %d | %s | %d | %d | %s | %s |"
            % (
                index,
                record["handle"],
                record["surface"],
                record["coverage"],
                format(record["reach_product"], ","),
                families or "none",
            )
        )
    if failed:
        lines.append("")
        lines.append(
            "Scope could not be read for: %s. They are not ranked, and the absence is a failed "
            "read, not a clean scope." % ", ".join(sorted(failed))
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="append the section to docs/HUNT-LOG.md")
    parser.add_argument("--handles", nargs="*", help="limit to these handles")
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--delay", type=float, default=1.0,
                        help="seconds between programs; HackerOne rate-limits a burst of reads")
    parser.add_argument("--username", default=os.environ.get("HACKERONE_USERNAME"))
    parser.add_argument("--token", default=os.environ.get("HACKERONE_TOKEN"))
    args = parser.parse_args()

    username, token = args.username, args.token
    if not username or not token:
        print("No HackerOne credentials: pass --username/--token or set the environment.")
        return 2
    handles = args.handles or program_handles()
    use_cache = not args.no_cache
    records: List[Dict[str, Any]] = []
    failed: List[str] = []
    for index, handle in enumerate(handles):
        cached = use_cache and os.path.exists(os.path.join(CACHE_DIR, handle + ".json"))
        if index and args.delay and not cached:
            time.sleep(args.delay)
        try:
            records.append(record_for(handle, username, token, use_cache=use_cache))
        except hackerone_api.HackerOneUnavailable as exc:
            if "rate limiting" in str(exc) and not os.environ.get("PROGRAM_ORDER_NO_RETRY"):
                # A burst of reads trips the API's limiter. Waiting and asking once more
                # is cheaper than a second run, and a second refusal still records a
                # failed read rather than an empty scope.
                time.sleep(20)
                try:
                    records.append(record_for(handle, username, token, use_cache=use_cache))
                    continue
                except hackerone_api.HackerOneUnavailable as again:
                    failed.append("%s (%s)" % (handle, again))
                    continue
            failed.append("%s (%s)" % (handle, exc))
        except hackerone_api.HackerOneCredentialsRejected:
            print("Credentials rejected; stopping rather than ranking a partial set as if complete.")
            return 3
    ordering = order(records)
    section = markdown(ordering, len(records), failed)
    print(section)
    if args.write:
        path = os.path.join(os.path.dirname(MATRIX), "HUNT-LOG.md")
        with open(path, "a", encoding="utf-8") as handle_out:
            handle_out.write(section)
        print("\nappended to %s" % path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

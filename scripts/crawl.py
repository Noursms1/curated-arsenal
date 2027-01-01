"""What an authenticated crawl would be for one program, printed with its reasons.

This prints the answer `engine.crawl.plan` computes and nothing else. It reads only what
this tree holds - the policy text under `data/policies/`, the reading under
`config/program_profiles.json` and the asset list under `data/engagements/` - so every
decision below is reproducible from a commit.

It sends nothing. A crawl needs the sealed session's material, and this script is not
given it: the session file it takes carries the labels and the proof, never a cookie or a
header, which is enough for a plan and not enough for a walk.

    python3 scripts/crawl.py                       # the reasons this module can give
    python3 scripts/crawl.py --program acme --seed https://app.acme.test/ \\
        --session /tmp/session.json --max-requests 20 --max-depth 2
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import crawl, policy_read, program_profiles  # noqa: E402

POLICIES = os.path.join(ROOT, "data", "policies")
ENGAGEMENTS = os.path.join(ROOT, "data", "engagements")


def _assets_for(handle: str) -> Optional[list]:
    """The asset list this tree holds for a program, or None when it holds none.

    None and an empty list are different answers: None is "no scope was read here", an
    empty list is "the scope was read and nothing in it may be touched".
    """
    path = os.path.join(ENGAGEMENTS, "%s.json" % handle)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle_file:
        document = json.load(handle_file)
    assets = document.get("assets")
    return assets if isinstance(assets, list) else None


def _read_for(handle: str) -> policy_read.PolicyRead:
    path = os.path.join(POLICIES, "%s.md" % handle)
    text = open(path, encoding="utf-8").read() if os.path.exists(path) else None
    return policy_read.PolicyRead(
        program=handle,
        text=text,
        source=("data/policies/%s.md" % handle) if text else None,
        profile=program_profiles.get_profile(handle),
    )


def _session_from(path: Optional[str]) -> Optional[Dict[str, Any]]:
    """The session's labels and proof, as a file. A file with material in it is refused.

    The refusal is the point: this script is a planning tool, and a session file that
    carries a cookie is a secret written to disk where the plan did not need one.
    """
    if not path:
        return None
    with open(path, encoding="utf-8") as handle:
        row = json.load(handle)
    if not isinstance(row, dict):
        raise SystemExit("the session file must hold one JSON object")
    if row.get("cookies") or row.get("headers"):
        raise SystemExit(
            "this session file carries material. A plan needs the labels and the proof, "
            "not the cookies: remove them before pointing this script at it."
        )
    return row


def table() -> str:
    lines = ["| reason | kind |", "| --- | --- |"]
    for row in crawl.refusals_table():
        lines.append("| `%s` | %s |" % (row["reason"], row["kind"]))
    return "\n".join(lines)


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--program", help="the program handle to plan a crawl for")
    parser.add_argument("--seed", help="the URL the crawl would start at")
    parser.add_argument("--session", help="a JSON file holding the session's labels and proof")
    parser.add_argument("--max-requests", type=int, default=None)
    parser.add_argument("--max-depth", type=int, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if not args.program:
        print(table())
        return 0
    if not args.seed:
        raise SystemExit("--seed is required with --program")

    plan = crawl.plan(
        session=_session_from(args.session),
        seed=args.seed,
        read=_read_for(args.program),
        assets=_assets_for(args.program),
        max_requests=args.max_requests,
        max_depth=args.max_depth,
    )
    if args.json:
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0

    print("%s on %s: %s" % (plan["program"], plan["host"], plan["state"]))
    print("plan id: %s" % plan["plan_id"])
    for item in plan["refusals"]:
        print("  %-26s %s" % (item["reason"], item["message"]))
    if plan["state"] == crawl.READY:
        print("bounds: %s requests, depth %s" % (plan["bounds"]["max_requests"],
                                                 plan["bounds"]["max_depth"]))
        print("pace: one request every %s seconds, from the policy's own rate"
              % plan["pace"].get("interval_seconds"))
        print("retention: %s days" % plan["retention"]["days"])
        proof = plan["session"].get("verified") or {}
        print("session: %s (%s), proof at %s" % (
            plan["session"]["label"], plan["session"]["host"], proof.get("url")))
        print("proof: %s with the session, %s without it, level %s" % (
            proof.get("status"), proof.get("anonymous_status"), proof.get("proof_level")))
        print("sealed at %s; the account's own capture time is not recorded"
              % plan["session"].get("sealed_at"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

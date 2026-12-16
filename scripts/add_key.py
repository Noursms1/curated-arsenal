#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Issue a per-caller API key and store only its hash.

    python scripts/add_key.py --label nour-laptop
    python scripts/add_key.py --label ci --plan pro --out /tmp/ci-key.txt
    python scripts/add_key.py --revoke nour-laptop
    python scripts/add_key.py --list

The plaintext key is printed once, or written to --out, and never stored. The
repository keeps only the sha256 hash, so a committed key file cannot be used
to authenticate. Revoking a caller sets "revoked": true on that entry and
leaves every other caller working.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS_FILE = os.path.join(BASE_DIR, "config", "api_keys.json")
sys.path.insert(0, BASE_DIR)

from engine import contract  # noqa: E402
from engine.keys import hash_key  # noqa: E402
from engine.plans import PlanCatalogue  # noqa: E402


def load():
    if not os.path.isfile(KEYS_FILE):
        return {"version": 1, "keys": []}
    with open(KEYS_FILE, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    payload.setdefault("keys", [])
    return payload


def save(payload):
    os.makedirs(os.path.dirname(KEYS_FILE), exist_ok=True)
    with open(KEYS_FILE, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def main():
    parser = argparse.ArgumentParser(description="Issue or revoke an API key.")
    parser.add_argument("--label", help="caller label, e.g. nour-laptop")
    parser.add_argument("--note", default=None, help="free-text note")
    parser.add_argument(
        "--plan",
        default=None,
        help="plan id from config/plans.json (default: the file's default plan)",
    )
    parser.add_argument("--out", default=None, help="write the plaintext key to this file")
    parser.add_argument("--revoke", metavar="LABEL", default=None, help="revoke a label")
    parser.add_argument("--list", action="store_true", help="list labels and state")
    args = parser.parse_args()

    payload = load()

    if args.list:
        if not payload["keys"]:
            print("no keys issued")
        for entry in payload["keys"]:
            state = "revoked" if entry.get("revoked") else "active"
            print(
                "%-24s %-8s %-8s %s"
                % (entry["label"], state, entry.get("plan") or "-", entry.get("created_at") or "")
            )
        return 0

    if args.revoke:
        for entry in payload["keys"]:
            if entry["label"] == args.revoke:
                entry["revoked"] = True
                save(payload)
                print("revoked %s" % args.revoke)
                return 0
        print("no key labelled %s" % args.revoke, file=sys.stderr)
        return 1

    if not args.label:
        parser.error("--label is required to issue a key")

    plans = PlanCatalogue(base_dir=BASE_DIR)
    if args.plan is not None and not plans.is_known(args.plan):
        parser.error(
            "unknown plan %r; config/plans.json knows: %s"
            % (args.plan, ", ".join(plans.ids()) or "none")
        )
    plan = plans.normalise(args.plan) or plans.default_id

    if any(entry["label"] == args.label for entry in payload["keys"]):
        print("a key labelled %s already exists; revoke it first" % args.label, file=sys.stderr)
        return 1

    plaintext = secrets.token_urlsafe(32)
    payload["keys"].append(
        {
            "label": args.label,
            "sha256": hash_key(plaintext),
            "created_at": contract.isoformat(contract.utc_now()),
            "revoked": False,
            "note": args.note,
            "plan": plan,
        }
    )
    save(payload)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(plaintext + "\n")
        os.chmod(args.out, 0o600)
        print("issued %s; plaintext written to %s" % (args.label, args.out))
    else:
        print("issued %s" % args.label)
        print("key (shown once): %s" % plaintext)
    print("only the hash is stored in %s" % os.path.relpath(KEYS_FILE, BASE_DIR))
    return 0


if __name__ == "__main__":
    sys.exit(main())

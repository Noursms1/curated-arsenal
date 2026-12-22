#!/usr/bin/env python3
"""Write the receipt for a transfer of files, from the files themselves.

The pilot hands files over person to person. This is the step that records what arrived,
and it is generated rather than typed: every size, hash and manifest hash below is computed
here from the bytes on disk. A receipt that was typed is a receipt nobody can check.

    python scripts/pack_receipt.py --case-id case_ab12cd34ef56 \
        --received-at 2026-12-22T14:05:00Z \
        --authorisation-claim client \
        --quoted northwind.apk=037a18fb... \
        --out /tmp/case_ab12cd34ef56 \
        /path/to/received/files

It writes `receipt.json` and `receipt.md` into `--out`, and prints the manifest hash. It
opens no file beyond reading its bytes: nothing is unzipped, parsed or run.

The receipt is issued in the `received` state. `accepted_for_review` is a decision a person
makes afterwards (`engine.receipt.accept`), and `--accept` records it here with a name on it.
A hash the customer quoted that does not match what arrived makes the case
`cannot_determine`, and the script then refuses to accept it and exits non-zero.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import receipt as receipt_module  # noqa: E402


def _parse_quoted(values):
    quoted = {}
    for item in values or []:
        name, _, digest = item.partition("=")
        if not name or not digest:
            raise SystemExit("--quoted takes name=sha256, and got %r" % item)
        quoted[name.strip()] = digest.strip().lower()
    return quoted


def _files(directory):
    entries = []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if not os.path.isfile(path) or name in ("receipt.json", "receipt.md"):
            continue
        with open(path, "rb") as handle:
            entries.append({"name": name, "data": handle.read()})
    return entries


def _write(directory, record):
    with open(os.path.join(directory, "receipt.json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    with open(os.path.join(directory, "receipt.md"), "w", encoding="utf-8") as handle:
        handle.write(receipt_module.render_markdown(record))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("directory", help="the directory the files were received into")
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--received-at", default=None,
                        help="ISO-8601 UTC; defaults to now")
    parser.add_argument("--authorisation-claim", default="",
                        help="what the customer says their right rests on, in their words")
    parser.add_argument("--quoted", action="append", default=[],
                        help="a hash the customer quoted, as name=sha256; repeatable")
    parser.add_argument("--accept", default=None,
                        help="record acceptance by this person, as accepted_for_review")
    parser.add_argument("--accept-note", default="")
    parser.add_argument("--out", default=None,
                        help="where to write receipt.json and receipt.md (default: the directory)")
    args = parser.parse_args(argv)

    files = _files(args.directory)
    if not files:
        raise SystemExit("no files in %s to receipt" % args.directory)
    moment = None
    if args.received_at:
        import calendar
        import time as time_module
        try:
            moment = calendar.timegm(time_module.strptime(args.received_at, "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            raise SystemExit("--received-at takes YYYY-MM-DDTHH:MM:SSZ")

    try:
        record = receipt_module.build(
            args.case_id, files, received_at=moment,
            authorisation_claim=args.authorisation_claim,
            quoted=_parse_quoted(args.quoted),
        )
    except receipt_module.ReceiptError as refused:
        print("refused: %s" % refused.message, file=sys.stderr)
        return 2

    # The receipt of what arrived is written before acceptance is attempted: the record of
    # the transfer exists whether or not the case can be accepted, and a refusal to accept
    # is not a reason to lose it.
    out = args.out or args.directory
    os.makedirs(out, exist_ok=True)
    _write(out, record)
    print("case %s: %s, %d file(s)" % (record["case_id"], record["state"], record["file_count"]))
    print("manifest sha256: %s" % record["manifest_sha256"])
    print("wrote %s and %s" % (os.path.join(out, "receipt.json"), os.path.join(out, "receipt.md")))

    if record["hash_check"]["result"] == receipt_module.HASH_CANNOT_DETERMINE:
        print("cannot_determine: a quoted hash does not match what arrived, so the case is "
              "not accepted", file=sys.stderr)
        return 3
    if args.accept:
        try:
            record = receipt_module.accept(record, by=args.accept, note=args.accept_note)
        except receipt_module.ReceiptError as refused:
            print("refused: %s" % refused.message, file=sys.stderr)
            return 2
        _write(out, record)
        print("accepted_for_review by %s" % record["acceptance"]["by"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

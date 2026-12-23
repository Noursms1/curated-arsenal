# -*- coding: utf-8 -*-
"""The receipt for a transfer of files: three states, and two rules that ride with them.

The rules these tests hold:

* a receipt is issued in `received` and says only what arrived;
* `accepted_for_review` is a decision with a person's name on it, and it is refused when a
  hash the customer quoted does not match what arrived;
* the word for the later judgement is never used on a receipt;
* the authorisation basis is the customer's statement, tagged `client_attested`, and a
  receipt never says it was established;
* the manifest hash covers every file and does not depend on the order they are listed in.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from engine import receipt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FILES = [
    {"name": "northwind.apk", "data": b"PK\x03\x04" + b"\x00" * 64},
    {"name": "policy.md", "data": b"# Policy\n\nNo automated scanners.\n"},
    {"name": "logcat.txt", "data": b"12-22 10:00:00 I/ActivityManager: start\n"},
]


def hashes():
    return {entry["name"]: entry["sha256"] for entry in receipt._entries(FILES)}


# ---------------------------------------------------------------- the manifest
def test_the_manifest_covers_every_file_and_ignores_the_order():
    forward = receipt.build("case_a", FILES)
    backward = receipt.build("case_a", list(reversed(FILES)))
    assert forward["manifest_sha256"] == backward["manifest_sha256"]
    assert forward["file_count"] == len(FILES)
    assert forward["total_bytes"] == sum(len(item["data"]) for item in FILES)

    changed = [dict(FILES[0], data=b"PK\x03\x04" + b"\x01" * 64)] + FILES[1:]
    assert receipt.build("case_a", changed)["manifest_sha256"] != forward["manifest_sha256"]


def test_a_receipt_with_no_files_is_refused():
    with pytest.raises(receipt.ReceiptError) as refused:
        receipt.build("case_a", [])
    assert refused.value.code == "no_files"


def test_a_receipt_without_a_case_is_refused():
    with pytest.raises(receipt.ReceiptError):
        receipt.build("", FILES)


# ---------------------------------------------------------------- what it says
def test_a_receipt_names_each_file_as_it_arrived():
    record = receipt.build("case_ab12", FILES, received_at=1797000000.0,
                           authorisation_claim="client")
    assert record["state"] == receipt.STATE_RECEIVED
    assert record["received_at"] == "2026-12-11T14:40:00Z"
    assert [entry["name"] for entry in record["files"]] == [item["name"] for item in FILES]
    assert [entry["bytes"] for entry in record["files"]] == [len(item["data"]) for item in FILES]
    assert record["files"][0]["sha256"] == hashes()["northwind.apk"]
    assert record["manifest_sha256"]


def test_authorisation_is_attested_and_never_established():
    record = receipt.build("case_ab12", FILES, authorisation_claim="I own the app")
    assert record["authorisation"] == {"basis": "client_attested",
                                       "claimed": "I own the app", "checked": False}
    rendered = receipt.render_markdown(record)
    assert "client_attested" in rendered
    assert "Not checked" in rendered


def test_the_word_for_the_later_judgement_is_not_on_a_receipt():
    record = receipt.build("case_ab12", FILES)
    rendered = receipt.render_markdown(record)
    assert receipt.NOT_A_RECEIPT_STATE not in json.dumps(record).lower()
    assert receipt.NOT_A_RECEIPT_STATE not in rendered.lower()


# ---------------------------------------------------------------- the quoted hashes
def test_matching_quoted_hashes_are_recorded_as_matching():
    record = receipt.build("case_ab12", FILES, quoted=hashes())
    assert record["hash_check"]["result"] == receipt.HASH_MATCHES
    assert record["hash_check"]["differences"] == []


def test_no_quoted_hash_is_nothing_to_check():
    record = receipt.build("case_ab12", FILES)
    assert record["hash_check"]["result"] == receipt.HASH_NOT_QUOTED


def test_a_different_hash_makes_the_case_cannot_determine_and_blocks_acceptance():
    quoted = hashes()
    quoted["northwind.apk"] = "0" * 64
    record = receipt.build("case_ab12", FILES, quoted=quoted)
    assert record["hash_check"]["result"] == receipt.HASH_CANNOT_DETERMINE
    assert record["hash_check"]["differences"][0]["name"] == "northwind.apk"
    with pytest.raises(receipt.ReceiptError) as refused:
        receipt.accept(record, by="Nour")
    assert refused.value.code == "cannot_determine"
    assert "cannot_determine" in receipt.render_markdown(record)


def test_a_file_the_customer_named_that_never_arrived_is_cannot_determine():
    quoted = hashes()
    quoted["screenshot.png"] = "1" * 64
    record = receipt.build("case_ab12", FILES, quoted=quoted)
    assert record["hash_check"]["result"] == receipt.HASH_CANNOT_DETERMINE
    difference = record["hash_check"]["differences"][0]
    assert difference["name"] == "screenshot.png"
    assert difference["arrived"] is None


# ---------------------------------------------------------------- acceptance
def test_acceptance_is_a_decision_with_a_person_and_a_time():
    record = receipt.build("case_ab12", FILES, quoted=hashes())
    accepted = receipt.accept(record, by="Nour", note="terms agreed", now=1797000100.0)
    assert accepted["state"] == receipt.STATE_ACCEPTED
    assert accepted["acceptance"] == {"by": "Nour", "at": "2026-12-11T14:41:40Z",
                                      "note": "terms agreed"}
    assert record["state"] == receipt.STATE_RECEIVED, "acceptance must not mutate the original"
    assert "Accepted for review" in receipt.render_markdown(accepted)


def test_acceptance_needs_a_person():
    record = receipt.build("case_ab12", FILES)
    with pytest.raises(receipt.ReceiptError) as refused:
        receipt.accept(record, by="  ")
    assert refused.value.code == "acceptance_needs_a_person"


def test_a_state_that_is_not_a_receipt_state_is_refused():
    record = receipt.build("case_ab12", FILES)
    record["state"] = receipt.NOT_A_RECEIPT_STATE
    with pytest.raises(receipt.ReceiptError) as refused:
        receipt.accept(record, by="Nour")
    assert refused.value.code == "unknown_state"


# ---------------------------------------------------------------- the script
def run_script(*args, cwd=None):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "pack_receipt.py")]
                          + list(args), capture_output=True, text=True, cwd=cwd or ROOT)


def test_the_script_writes_a_receipt_from_the_files_it_was_given(tmp_path):
    received = tmp_path / "received"
    received.mkdir()
    (received / "northwind.apk").write_bytes(FILES[0]["data"])
    (received / "policy.md").write_bytes(FILES[1]["data"])
    digest = hashes()["northwind.apk"]

    done = run_script(str(received), "--case-id", "case_ab12cd34ef56",
                      "--received-at", "2026-12-22T14:05:00Z",
                      "--authorisation-claim", "client",
                      "--quoted", "northwind.apk=%s" % digest,
                      "--out", str(tmp_path / "out"))
    assert done.returncode == 0, done.stderr
    record = json.loads((tmp_path / "out" / "receipt.json").read_text())
    assert record["state"] == receipt.STATE_RECEIVED
    assert record["hash_check"]["result"] == receipt.HASH_MATCHES
    assert record["manifest_sha256"] in done.stdout
    assert (tmp_path / "out" / "receipt.md").exists()


def test_the_script_refuses_to_accept_a_case_whose_quoted_hash_is_wrong(tmp_path):
    received = tmp_path / "received"
    received.mkdir()
    (received / "northwind.apk").write_bytes(FILES[0]["data"])

    done = run_script(str(received), "--case-id", "case_ab12cd34ef56",
                      "--quoted", "northwind.apk=%s" % ("0" * 64),
                      "--accept", "Nour", "--out", str(tmp_path / "out"))
    assert done.returncode != 0
    assert "cannot_determine" in done.stderr
    record = json.loads((tmp_path / "out" / "receipt.json").read_text())
    assert record["state"] == receipt.STATE_RECEIVED
    assert record["hash_check"]["result"] == receipt.HASH_CANNOT_DETERMINE

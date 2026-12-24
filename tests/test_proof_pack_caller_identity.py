"""A claim about another application needs a run that recorded its caller.

The rule the pack enforces: a claim that something outside the app can reach a
component rests on a run whose caller was observed - package, UID, certificate,
the raw intent, the component and its state, the version, the build hash and the
raw result. A run that recorded none of that cannot carry it, and the verdict
says which field is missing rather than only that something is.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "engine"))

import proof_pack  # noqa: E402


def full_record():
    """A run record carrying all nine, in the shape engine/mobile_intent_survey.py writes."""
    return {
        "apk": {"sha256": "a" * 64},
        "probe": {
            "intent": "act=android.intent.action.SEND cmp=com.example/.share.ShareReceiverActivity",
            "component": "com.example/.share.ShareReceiverActivity",
            "exported": True,
            "enabled": True,
            "permission": None,
            "response": {"result_code": 1, "data_back": {"extras": {"token": "abc"}}},
            "caller": {
                "harness_package": "com.pct.intentharness",
                "harness_uid": "10123",
                "target_package": "com.example",
                "target_uid": "10124",
                "harness_certificate_sha256": "b" * 64,
                "target_certificate_sha256": "c" * 64,
                "certificates_differ": True,
                "uids_differ": True,
                "harness_uid_is_application": True,
                "unobserved": [],
            },
            "device": {"api": "30", "release": "11", "fingerprint": "emulator/x/y"},
        },
    }


def links_with(record):
    return [
        {"id": "L1", "kind": "manifest export state", "tag": proof_pack.RECOMPUTED,
         "shows": "the component is exported"},
        {"id": "L2", "kind": "the harness run", "tag": proof_pack.OBSERVED,
         "shows": "a harness sent one SEND intent and the activity answered it",
         "run": {"caller_gaps": proof_pack.caller_gaps(record)}},
    ]


def claim():
    return proof_pack.claim(
        id="C-1",
        statement="another application on the device can start the share activity",
        chain=["L1", "L2"],
        would_change="a run whose caller is recorded as a different application",
        steps=[{"does": "send one SEND intent from a separate application", "using": ["L2"]}],
        requires="unrelated_caller",
    )


def test_a_run_that_never_recorded_its_caller_cannot_carry_the_claim():
    record = full_record()
    del record["probe"]["caller"]
    verdict = proof_pack.judge(claim(), links_with(record))
    assert verdict["verdict"] == proof_pack.CANNOT_DETERMINE
    assert "harness_uid" in verdict["reason"]
    assert "the harness package and the UID it ran as" in verdict["reason"]


def test_the_claim_stands_when_the_run_records_all_nine():
    verdict = proof_pack.judge(claim(), links_with(full_record()))
    assert proof_pack.caller_gaps(full_record()) == []
    assert verdict["verdict"] == proof_pack.SUPPORTED


def test_an_absent_permission_is_recorded_and_a_missing_key_is_not():
    """The component having no android:permission is a fact; not asking is not."""
    record = full_record()
    assert proof_pack.caller_gaps(record) == []
    del record["probe"]["permission"]
    gaps = proof_pack.caller_gaps(record)
    assert len(gaps) == 1 and "probe.permission" in gaps[0]

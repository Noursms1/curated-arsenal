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
            # ActivityManager's own record of who started the activity, which is what
            # the caller's identity has to rest on; the harness's self-report sits
            # beside it and is compared, never substituted.
            "calling": {
                "source": "dumpsys activity activities",
                "raw": ["* ActivityRecord{abc u0 com.example/.share.ShareReceiverActivity t1}",
                        "mCallingUid=10123 mCallingPackage=com.pct.intentharness"],
                "uid": "10123",
                "package": "com.pct.intentharness",
                "unobserved": None,
            },
            "caller": {
                "harness_package": "com.pct.intentharness",
                "harness_uid": "10123",
                "harness_self_reported_uid": "10123",
                "harness_self_reported_package": "com.pct.intentharness",
                "harness_uid_agrees": True,
                "harness_package_agrees": True,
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


def test_a_null_certificate_is_a_gap_and_a_null_permission_is_a_fact():
    """Null means two different things, and the record may not let them look alike.

    A component with no android:permission records null, and that is a fact about the
    build. A certificate digest recorded as null is nobody having read the
    certificate - the tool was missing, not the certificate - so it is a gap, and the
    pack names the digest itself rather than only the comparison derived from it.
    """
    record = full_record()
    record["probe"]["caller"]["harness_certificate_sha256"] = None
    record["probe"]["caller"]["target_certificate_sha256"] = None
    del record["probe"]["caller"]["certificates_differ"]
    gaps = proof_pack.caller_gaps(record)
    assert len(gaps) == 1, gaps
    assert "probe.caller.harness_certificate_sha256" in gaps[0]
    assert "probe.caller.target_certificate_sha256" in gaps[0]

    # The permission stays null and is not a gap: that null is the observation.
    assert "permission" not in " ".join(gaps)
    assert proof_pack.caller_gaps(full_record()) == []


def test_the_certificate_reader_says_which_binary_it_could_not_run():
    """A missing apksigner is recorded as a reason naming the path, not as a null.

    The run that exposed this had build-tools on the runner the whole time and still
    recorded two null digests, because the path was left to PATH. The reason is what
    makes that visible instead of looking like a build with no certificate.
    """
    from engine import mobile_intent_survey as survey

    tool, why = survey.resolve_apksigner("/nonexistent/build-tools/apksigner")
    assert tool is None
    assert "/nonexistent/build-tools/apksigner" in why
    digest, why = survey.certificate_fingerprint("/tmp/whatever.apk",
                                                 "/nonexistent/build-tools/apksigner")
    assert digest is None
    assert "/nonexistent/build-tools/apksigner" in why


class _Device:
    """The two shell calls the caller block makes, answered the way a device answers."""

    def __init__(self, uids):
        self.uids = uids

    def shell(self, command, timeout=None):
        for package, uid in self.uids.items():
            if package in command:
                return 0, "package:%s uid:%s" % (package, uid)
        return 0, ""

    def shell_text(self, command, timeout=None):
        return ""


class _Args:
    target = "com.example"
    harness_package = "com.pct.intentharness"
    harness_apk = None
    apk = None
    apksigner = None


def test_a_run_with_a_named_apksigner_records_all_nine(tmp_path):
    """The wiring end to end, with a stand-in apksigner: no gaps remain.

    This is not a run and does not pretend to be one - the digests come from a script
    that prints them. What it holds is that the record shape the driver writes, given
    a working certificate reader and a device that answers, leaves none of the nine
    out, so the next real run has somewhere to land.
    """
    from engine import mobile_intent_survey as survey

    tool = tmp_path / "apksigner"
    # The double prints what apksigner actually prints, label and signer number
    # included, so the test cannot pass on a shape that is easier than reality.
    tool.write_text("#!/bin/sh\n"
                    "for a in \"$@\"; do case \"$a\" in *.apk) f=\"$a\";; esac; done\n"
                    "case \"$f\" in *harness.apk) d=" + "b" * 64 + ";; *) d=" + "c" * 64 + ";; esac\n"
                    "echo \"Signer #1: certificate SHA-256 digest: $d\"\n")
    tool.chmod(0o755)
    harness = tmp_path / "harness.apk"
    target = tmp_path / "target.apk"
    harness.write_bytes(b"harness")
    target.write_bytes(b"target")

    args = _Args()
    args.harness_apk = str(harness)
    args.apk = str(target)
    args.apksigner = str(tool)
    device = _Device({"com.pct.intentharness": "10168", "com.example": "10167"})
    block = survey.caller_block(device, args, {"harness": {"package": "com.pct.intentharness",
                                                           "uid": "10168"}})
    assert block["apksigner"] == str(tool)
    # The value is the digest, not the digest plus the label apksigner printed.
    assert block["harness_certificate_sha256"] == "b" * 64
    assert block["target_certificate_sha256"] == "c" * 64
    assert block["certificates_differ"] is True
    assert block["uids_differ"] is True
    assert block["harness_uid_is_application"] is True
    assert block["unobserved"] == []

    record = full_record()
    record["probe"]["caller"] = block
    assert proof_pack.caller_gaps(record) == []


def test_the_start_line_is_kept_verbatim_as_its_own_field():
    """The system's own line about who started the activity, out of the buffer.

    ActivityTaskManager writes "START u0 {...} from uid N" and system_server writes it,
    not the caller. The record used to keep only the first 400 log lines, which threw
    the send and the receipt away; the line is now its own field.
    """
    from engine import mobile_intent_survey as survey

    log = (
        "12-24 22:11:40.0 434 500 I ActivityManager: Start proc 10168:com.pct.intentharness\n"
        "12-24 22:11:47.9 434 500 I ActivityTaskManager: START u0 "
        "{act=android.intent.action.SEND cmp=com.example/.share.ShareReceiverActivity "
        "(has extras)} from uid 10123\n"
        "12-24 22:11:48.0 434 500 I ActivityTaskManager: Displayed com.example/.share.ShareReceiverActivity\n"
    )
    lines = survey.activity_start_lines(log, "com.example.share.ShareReceiverActivity")
    assert len(lines) == 1, lines
    assert "from uid 10123" in lines[0]
    assert lines[0].startswith("12-24 22:11:47.9")


class _DumpsysDevice:
    def __init__(self, out):
        self.out = out

    def shell(self, command, timeout=None):
        assert "dumpsys activity activities" in command
        return 0, self.out


def test_the_system_record_of_the_caller_is_parsed_or_named_absent():
    """mCallingUid and mCallingPackage come from ActivityManager, raw lines beside them."""
    from engine import mobile_intent_survey as survey

    dumpsys = (
        "  * Task{1a2b3c #123 type=standard A=10124:com.example}\n"
        "    * ActivityRecord{d4e5f6 u0 com.example/.share.ShareReceiverActivity t123}\n"
        "      mCallingUid=10123 mCallingPackage=com.pct.intentharness\n"
        "      mLaunchedFromBubble=false\n"
    )
    block = survey.calling_from_dumpsys(_DumpsysDevice(dumpsys),
                                        "com.example.share.ShareReceiverActivity")
    assert block["uid"] == "10123"
    assert block["package"] == "com.pct.intentharness"
    assert any("mCallingUid" in line for line in block["raw"])
    assert block["unobserved"] is None

    missing = survey.calling_from_dumpsys(_DumpsysDevice("  * nothing\n"),
                                          "com.example.share.ShareReceiverActivity")
    assert missing["uid"] is None and missing["package"] is None
    assert "no activity record" in missing["unobserved"]


def test_a_self_reported_uid_that_disagrees_with_the_system_is_a_gap():
    """The harness's own number never wins, and a disagreement is the finding.

    PackageManager is asked every time; the harness's claim is recorded beside it. A
    run where the two differ cannot carry a claim about who called, because the run
    is contradicting itself about the one fact the claim turns on.
    """
    record = full_record()
    record["probe"]["caller"]["harness_self_reported_uid"] = "99999"
    record["probe"]["caller"]["harness_uid_agrees"] = False
    gaps = proof_pack.caller_gaps(record)
    assert len(gaps) == 1, gaps
    assert "99999" in gaps[0] and "10123" in gaps[0]

    # And the system's record is required in its own right.
    record = full_record()
    del record["probe"]["calling"]
    gaps = proof_pack.caller_gaps(record)
    assert any("probe.calling.uid" in gap for gap in gaps), gaps
    assert any("probe.calling.package" in gap for gap in gaps), gaps

"""A claim about another application needs a run that recorded its caller.

The rule the pack enforces: a claim that something outside the app can reach a
component rests on a run whose caller was observed - package, UID, certificate,
the raw intent, the component and its state, the version, the build hash and the
raw result. A run that recorded none of that cannot carry it, and the verdict
says which field is missing rather than only that something is.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "engine"))

import proof_pack  # noqa: E402
from engine import mobile_intent_survey as survey  # noqa: E402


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
            "caller_chains": {"logcat": {"present": True, "uid": "10123",
                                         "package": "com.pct.intentharness",
                                         "unobserved": None},
                              "dumpsys": {
                "source": "dumpsys activity",
                "taken_at": 1700000000.25,
                "raw": ["* ActivityRecord{abc u0 com.example/.share.ShareReceiverActivity t1}",
                        "mCallingUid=10123 mCallingPackage=com.pct.intentharness"],
                "mCallingUid": "mCallingUid=10123",
                "mCallingPackage": "mCallingPackage=com.pct.intentharness",
                "uid": "10123",
                "package": "com.pct.intentharness",
                "unobserved": None,
            }},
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


def test_the_start_line_is_searched_in_a_window_the_send_bounds():
    """The system's line, found inside a window that says where it looked.

    A counted slice cannot tell "not in the log" from "not in the part I kept". The
    window is bounded by the device's clock around the send, carries a hash of what it
    held and its place in the buffer, and an empty result still carries all of that.
    """

    log = (
        "1700000000.100  434  500 I ActivityManager: Start proc 10168:com.pct.intentharness\n"
        "1700000000.900  434  500 I ActivityTaskManager: START u0 "
        "{act=android.intent.action.SEND cmp=com.example/.share.ShareReceiverActivity "
        "(has extras)} from uid 10123\n"
        "1700000001.100  434  500 I ActivityTaskManager: Displayed com.example/.share.ShareReceiverActivity\n"
        "1700000600.000  434  500 I Unrelated: an hour later, outside the window\n"
    )
    lines, window = survey.log_window(log, 1700000000.0, 1700000001.5)
    assert window["lines"] == 3, window
    assert window["first_line_index"] == 0 and window["last_line_index"] == 2
    assert window["started_at"] == 1700000000.0 and window["ended_at"] == 1700000001.5
    assert window["sha256"] and len(window["sha256"]) == 64
    assert all("Unrelated" not in line for line in lines)

    found = survey.activity_start(lines, "com.example.share.ShareReceiverActivity", window)
    assert found["found"] is True
    assert len(found["lines"]) == 1
    assert "from uid 10123" in found["lines"][0]
    assert found["lines"][0].startswith("1700000000.900")
    assert found["window"]["sha256"] == window["sha256"]

    absent = survey.activity_start(lines, "com.example.OtherActivity", window)
    assert absent["found"] is False and absent["lines"] == []
    assert absent["window"]["buffer_lines"] == 4
    assert absent["searched_for"].endswith("com.example.OtherActivity")


class _DumpsysDevice:
    def __init__(self, out):
        self.out = out

    def shell(self, command, timeout=None):
        assert "dumpsys activity" in command
        return 0, self.out


def test_the_system_record_of_the_caller_is_parsed_or_named_absent():
    """mCallingUid and mCallingPackage come from ActivityManager, raw lines beside them."""

    dumpsys = (
        "  * Task{1a2b3c #123 type=standard A=10124:com.example}\n"
        "    * ActivityRecord{d4e5f6 u0 com.example/.share.ShareReceiverActivity t123}\n"
        "      mCallingUid=10123 mCallingPackage=com.pct.intentharness\n"
        "      mLaunchedFromBubble=false\n"
    )
    block = survey.calling_from_dumpsys(_DumpsysDevice(dumpsys),
                                        "com.example.share.ShareReceiverActivity",
                                        expect_uid="10123", taken_at=1700000000.25)
    assert block["uid"] == "10123"
    assert block["package"] == "com.pct.intentharness"
    # The assignment as the system printed it, beside the parsed value.
    # Bare values, with the line kept verbatim in raw and the authority named.
    assert block["mCallingUid"] == "10123"
    assert block["mCallingPackage"] == "com.pct.intentharness"
    assert "raw holds the line verbatim" in block["authoritative"]
    assert block["taken_at"] == 1700000000.25
    assert any("mCallingUid" in line for line in block["raw"])
    assert block["unobserved"] is None

    missing = survey.calling_from_dumpsys(_DumpsysDevice("  * nothing\n"),
                                          "com.example.share.ShareReceiverActivity",
                                          expect_uid="10168")
    assert missing["uid"] is None and missing["package"] is None
    assert "carried the calling uid this send came from" in missing["unobserved"]
    assert len(missing["attempts"]) == 3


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
    del record["probe"]["caller_chains"]["dumpsys"]
    gaps = proof_pack.caller_gaps(record)
    assert any("probe.caller_chains.dumpsys.uid" in gap for gap in gaps), gaps
    assert any("probe.caller_chains.dumpsys.package" in gap for gap in gaps), gaps


def test_a_dry_run_is_never_evidence_and_a_failed_attempt_keeps_its_reason():
    """The pack takes the counted run and only one, and shows what ran before it.

    A dry run proves the capture can see; counting it would be choosing the run that
    looks nice. A failed attempt before the counted one stays in the record with its
    reason, and an attempt that failed without one is refused rather than glossed.
    """
    record = {"kind": "dry_run", "attempts": [{"kind": "dry_run", "outcome": "pass"}]}
    problem = proof_pack.record_kind_problem(record)
    assert problem and "dry run" in problem

    counted = {
        "kind": "evidence",
        "attempts": [
            {"kind": "dry_run", "outcome": "pass", "reason": None},
            {"kind": "evidence", "outcome": "fail", "reason": "network_not_cut"},
            {"kind": "evidence", "outcome": "pass", "reason": None},
        ],
    }
    assert proof_pack.record_kind_problem(counted) is None

    silent = {"kind": "evidence",
              "attempts": [{"kind": "evidence", "outcome": "fail", "reason": None}]}
    problem = proof_pack.record_kind_problem(silent)
    assert problem and "does not say why" in problem

    no_attempts = {"kind": "evidence", "attempts": []}
    assert proof_pack.record_kind_problem(no_attempts)

    # A record written before the field existed says so, and that is accepted; one
    # that says nothing at all is refused, because an unclassified record and a
    # classified one must not look alike.
    legacy = proof_pack.record_kind_problem({"kind": "legacy_unclassified", "attempts": []})
    assert legacy is None
    silent_kind = proof_pack.record_kind_problem({"attempts": []})
    assert silent_kind and "does not say what it is" in silent_kind


def test_the_window_names_the_buffers_it_read_and_the_capture_delta():
    """A window that cannot say which buffers it read cannot be checked."""

    log = "1700000000.500  1 1 I ActivityTaskManager: START u0 {cmp=com.example/.A} from uid 10123\n"
    _, window = survey.log_window(log, 1700000000.0, 1700000001.0)
    assert window["buffers"] == ["main", "system"]
    assert window["source"].endswith("-v epoch")

    assert survey.capture_delta(1700000000.0, 1700000000.75) == 0.75
    assert survey.capture_delta(None, 1700000000.75) is None


class _UidDevice:
    def __init__(self, listing, ps=""):
        self.listing = listing
        self.ps = ps

    def shell(self, command, timeout=None):
        if "pm list packages -U" in command:
            return 0, self.listing
        if "ps -A" in command:
            return 0, self.ps
        raise AssertionError("unexpected command: %s" % command)


def test_the_logcat_chain_is_complete_without_the_caller_saying_anything():
    """Android names the calling uid, PackageManager names the package.

    The START line is system_server's, and the uid-to-package mapping is
    PackageManager's, so this chain never touches what the harness reported about
    itself. When either half is missing the chain says which half.
    """

    listing = "package:com.pct.intentharness uid:10168\npackage:com.example uid:10167\n"
    ps = "PID NAME\n1 init\n495 system_server\n503 com.pct.intentharness\n"
    log = ("1700000000.900 495 2351 I ActivityTaskManager: START u0 "
           "{cmp=com.example/.share.ShareReceiverActivity} from uid 10168\n")
    lines, window = survey.log_window(log, 1700000000.0, 1700000001.0)
    chain = survey.caller_chain_from_logcat(_UidDevice(listing, ps),
                                            "com.example.share.ShareReceiverActivity",
                                            lines, window)
    assert chain["present"] is True
    assert chain["uid"] == "10168"
    assert chain["package"] == "com.pct.intentharness"
    assert chain["resolved_by"] == "pm list packages -U"
    # The writer, resolved against the system rather than trusted from the tag.
    assert chain["writer_pid"] == "495"
    assert chain["writer_tid"] == "2351"
    assert chain["writer_process"] == "system_server"
    assert chain["writer_is_system"] is True
    assert chain["unobserved"] is None

    empty, window2 = survey.log_window("1700000600.0 1 1 I Other: nothing\n",
                                       1700000000.0, 1700000001.0)
    absent = survey.caller_chain_from_logcat(_UidDevice(listing),
                                             "com.example.share.ShareReceiverActivity",
                                             empty, window2)
    assert absent["present"] is False
    assert "no ActivityTaskManager START line" in absent["unobserved"]
    assert absent["window"]["buffer_lines"] == 1


def test_a_gap_in_a_chain_is_a_gap_in_the_caller_block():
    """An empty list above a populated one reads as "no gaps", so the gap rises."""

    class _Dev:
        def shell(self, command, timeout=None):
            return 0, "package:com.example uid:10123\npackage:com.pct.intentharness uid:10168\n"

    args = _Args()
    block = survey.caller_block(_Dev(), args, {}, chains={
        "logcat": {"present": True, "unobserved": None},
        "dumpsys": {"unobserved": "no activity record for com.example in dumpsys activity"},
    })
    assert any("probe.caller_chains.dumpsys" in reason for reason in block["unobserved"]), block


def test_a_line_written_by_something_other_than_system_server_is_not_proof():
    """Any process can write a log line with any tag; the writer is what decides."""

    listing = "package:com.pct.intentharness uid:10168\npackage:com.example uid:10167\n"
    ps = "PID NAME\n1 init\n495 system_server\n424 perfetto\n"
    log = ("1700000000.900 424 2351 I ActivityTaskManager: START u0 "
           "{cmp=com.example/.share.ShareReceiverActivity} from uid 10168\n")
    lines, window = survey.log_window(log, 1700000000.0, 1700000001.0)
    chain = survey.caller_chain_from_logcat(_UidDevice(listing, ps),
                                            "com.example.share.ShareReceiverActivity",
                                            lines, window)
    assert chain["writer_process"] == "perfetto"
    assert chain["writer_is_system"] is False
    assert chain["present"] is False
    assert "not by system_server" in chain["unobserved"]
    assert "424" in chain["unobserved"]


class _DumpsysSequence:
    def __init__(self, outs):
        self.outs = outs
        self.seen = []

    def shell(self, command, timeout=None):
        self.seen.append(command)
        return 0, self.outs.get(command, "")


def test_every_dumpsys_command_is_tried_and_each_attempt_is_recorded():
    """A finished activity leaves the stack, so each place it could be is recorded."""

    recents = ("  Recent #0: Task{abc}\n    intent={act=android.intent.action.SEND "
               "cmp=com.example/.share.ShareReceiverActivity}\n")
    activities = ("  * ActivityRecord{abc u0 com.example/.share.ShareReceiverActivity t1}\n"
                  "    mCallingUid=10168 mCallingPackage=com.pct.intentharness\n")
    device = _DumpsysSequence({"dumpsys activity recents": recents,
                               "dumpsys activity activities": activities})
    block = survey.calling_from_dumpsys(device, "com.example.share.ShareReceiverActivity",
                                        expect_uid="10168", taken_at=1.5)
    assert device.seen == ["dumpsys activity recents", "dumpsys activity activities"]
    assert block["source"] == "dumpsys activity activities"
    assert block["uid"] == "10168" and block["package"] == "com.pct.intentharness"
    assert block["mCallingUid"] == "10168"
    attempts = block["attempts"]
    assert attempts[0]["command"] == "dumpsys activity recents" and not attempts[0]["found"]
    assert "no mCallingUid" in attempts[0]["unobserved"]
    assert attempts[1]["found"] is True

    empty = survey.calling_from_dumpsys(_DumpsysSequence({}),
                                        "com.example.share.ShareReceiverActivity",
                                        expect_uid="10168")
    assert empty["uid"] is None and len(empty["attempts"]) == 3
    assert "carried the calling uid this send came from" in empty["unobserved"]


class _LauncherDumpsys:
    """The shape that fooled it: recents names the app, with the launcher as caller."""

    def __init__(self):
        self.seen = []

    def shell(self, command, timeout=None):
        self.seen.append(command)
        if command == "dumpsys activity recents":
            return 0, ("  Recent #0: Task{abc}\n"
                       "    intent={act=android.intent.action.SEND "
                       "cmp=com.example/.share.ShareReceiverActivity}\n"
                       "    mCallingUid=u0a152 mCallingPackage=com.google.android.apps.nexuslauncher\n")
        if command == "dumpsys activity activities":
            return 0, ("  * ActivityRecord{abc u0 com.example/.share.ShareReceiverActivity t1}\n"
                       "    mCallingUid=10168 mCallingPackage=com.pct.intentharness\n")
        return 0, ""


def test_a_record_naming_another_caller_is_a_contradiction_not_a_find():
    """A `found` that finds the wrong thing is worse than a `not found`.

    `dumpsys activity recents` carries an entry for the app being launched, and reading
    it as the receipt of the intent is how a chain came back naming the launcher. The
    record must match the component *and* the uid the send came from.
    """

    device = _LauncherDumpsys()
    block = survey.calling_from_dumpsys(device, "com.example.share.ShareReceiverActivity",
                                        expect_uid="10168")
    assert block["present"] is True
    assert block["uid"] == "10168" and block["package"] == "com.pct.intentharness"
    assert block["source"] == "dumpsys activity activities"
    assert len(block["contradictions"]) == 1
    contradiction = block["contradictions"][0]
    assert contradiction["uid"] == "u0a152"
    assert contradiction["package"] == "com.google.android.apps.nexuslauncher"
    assert "not the receipt of this intent" in contradiction["why"]
    # The value is bare and the line is kept verbatim beside it.
    assert block["mCallingUid"] == "10168"
    assert any("mCallingUid=10168" in line for line in block["raw"])


def test_two_chains_naming_different_callers_are_a_finding_and_a_gap():
    """A disagreement is the finding, and neither chain stands as the caller."""

    chains = survey.chains_with_agreement(
        {"present": True, "uid": "10168", "package": "com.pct.intentharness"},
        {"present": True, "uid": "u0a152",
         "package": "com.google.android.apps.nexuslauncher"})
    disagreement = chains["disagree"]
    assert disagreement["logcat_uid"] == "10168"
    assert disagreement["dumpsys_uid"] == "u0a152"
    assert "neither stands as the caller" in disagreement["why"]

    class _Dev:
        def shell(self, command, timeout=None):
            return 0, "package:com.example uid:10167\n"

    block = survey.caller_block(_Dev(), _Args(), {}, chains=chains)
    assert any("probe.caller_chains.disagree" in reason for reason in block["unobserved"])

    record = full_record()
    record["probe"]["caller_chains"]["disagree"] = disagreement
    gaps = proof_pack.caller_gaps(record)
    assert any("name different callers" in gap for gap in gaps), gaps


def test_a_dumpsys_that_finds_nothing_says_which_uid_it_wanted():

    class _Empty:
        def shell(self, command, timeout=None):
            return 0, "  no records\n"

    block = survey.calling_from_dumpsys(_Empty(), "com.example.share.ShareReceiverActivity",
                                        expect_uid="10168")
    assert block["present"] is False
    assert "10168" in block["unobserved"]
    assert len(block["attempts"]) == 3


def test_the_absence_sentence_names_the_uid_the_log_line_carries_and_leads_with_the_reason():
    """Two things the sentence a reader meets first has to do.

    It names the uid this send came from - the one the log line carries - so the record
    never reads "(None)" where it says 10168 two fields away. And it leads with the
    command that named the component but carried no calling uid, because that is the
    reason the chain is absent; commands that never saw the component are detail.
    """
    component = "com.northwind.tickets.share.ShareReceiverActivity"
    logcat_chain = {"present": True, "uid": "10168", "package": "com.pct.intentharness"}
    dumpsys_chain = {
        "present": False, "uid": None, "package": None, "unobserved": None,
        "attempts": [
            {"command": "dumpsys activity recents", "found": False,
             "unobserved": "no line naming %s in dumpsys activity recents" % component},
            {"command": "dumpsys activity activities", "found": False,
             "unobserved": "no line naming %s in dumpsys activity activities" % component},
            {"command": "dumpsys activity", "found": False,
             "unobserved": "dumpsys activity names %s but carries no mCallingUid" % component},
        ],
    }
    chains = survey.chains_with_agreement(logcat_chain, dumpsys_chain, component=component)
    sentence = chains["dumpsys"]["unobserved"]
    assert "10168" in sentence
    assert "from the logcat chain" in sentence
    assert "None" not in sentence
    assert sentence.index("carries no mCallingUid") < sentence.index("no line naming")
    assert chains["disagree"] is None


def test_a_read_with_no_component_names_no_component():
    """An unknown component is a gap, and the sentence says so without inventing one."""
    class _Empty:
        def shell(self, command, timeout=None):
            return 0, ""

    block = survey.calling_from_dumpsys(_Empty(), None, expect_uid=None)
    assert block["present"] is False
    assert "None" not in block["unobserved"]
    assert "no ActivityManager record of the caller" in block["unobserved"]
    assert "naming None" not in block["unobserved"]
    assert "a uid no chain recorded" in block["unobserved"]


def test_a_known_uid_is_not_erased_by_a_read_that_found_nothing():
    """PackageManager's uid stays in the sentence instead of being replaced by an absence."""
    class _Empty:
        def shell(self, command, timeout=None):
            return 0, "  no records\n"

    block = survey.calling_from_dumpsys(_Empty(), "com.example/.share.ShareReceiverActivity",
                                        expect_uid="10168")
    assert block["present"] is False
    assert "uid 10168, from the package manager" in block["unobserved"]
    assert "a uid no chain recorded" not in block["unobserved"]


def test_a_uid_package_manager_gave_survives_a_log_line_that_carries_none():
    """The re-render must not replace a known uid with "a uid no chain recorded"."""
    dumpsys_chain = {"present": False, "uid": None, "package": None, "unobserved": None,
                     "attempts": [{"command": "dumpsys activity", "found": False,
                                   "unobserved": "no line naming com.example/.Share"}]}
    chains = survey.chains_with_agreement({"present": False, "uid": None},
                                          dumpsys_chain,
                                          component="com.example/.Share",
                                          known_uid="10168")
    assert "uid 10168, from the package manager" in chains["dumpsys"]["unobserved"]
    assert "a uid no chain recorded" not in chains["dumpsys"]["unobserved"]


LAUNCHER_RECENTS = (
    "  Recent #0: Task{abc #12 type=standard A=10167:com.northwind.tickets}\n"
    "    intent={act=android.intent.action.SEND cmp=com.northwind.tickets/.share.ShareReceiverActivity}\n"
    "    mCallingUid=u0a152 mCallingPackage=com.google.android.apps.nexuslauncher\n"
)


class _LauncherDevice:
    """A device whose only record of the component names the launcher."""

    def shell(self, command, timeout=None):
        if "pm list packages -U" in command:
            return 0, ("package:com.pct.intentharness uid:10168\n"
                       "package:com.google.android.apps.nexuslauncher uid:u0a152\n")
        if command == "dumpsys activity recents":
            return 0, LAUNCHER_RECENTS
        return 0, ""


def test_the_fallback_read_asks_for_the_uid_package_manager_gave():
    """The read taken when the send-time read came back empty is not a weaker read.

    Without the uid, the launcher's record is accepted as this send's record and the
    chain names the launcher - which is the dry run of 25 Dec 2026.
    """
    block = survey.calling_at_send_end(_LauncherDevice(),
                                       "com.northwind.tickets/.share.ShareReceiverActivity",
                                       "10168", 1798157557.67)
    assert block["present"] is False
    assert block["uid"] is None
    assert len(block["contradictions"]) == 1
    assert block["contradictions"][0]["uid"] == "u0a152"
    assert "uid 10168, from the package manager" in block["unobserved"]


def test_the_fallback_keeps_a_read_that_already_answered():
    captured = {"source": "dumpsys activity activities", "uid": "10168", "present": True,
                "component": "com.northwind.tickets/.share.ShareReceiverActivity",
                "taken_at": 1798157556.5}

    class _Unasked:
        def shell(self, command, timeout=None):
            raise AssertionError("the fallback read should not have run")

    block = survey.calling_at_send_end(_Unasked(),
                                       "com.northwind.tickets/.share.ShareReceiverActivity",
                                       "10168", 1798157557.67, sent_at=1798157554.99,
                                       captured=captured)
    assert block is captured


FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                       "proof_pack_caller", "launcher_incident.json")


class _FixtureDevice:
    """The dry run's device, answering from the fixture instead of from adb.

    `answers_package_manager` models the moment the record was taken: on the dry run
    the package manager answered, and a device where it has not answered yet is the
    same fixture with that one answer withheld.
    """

    def __init__(self, incident):
        self.incident = incident
        self.answers_package_manager = True
        self.asked = []

    def shell(self, command, timeout=None):
        self.asked.append(command)
        if "pm list packages -U" in command:
            return 0, self.incident["packages"] if self.answers_package_manager else ""
        if "ps -A" in command:
            return 0, self.incident["ps"]
        return 0, self.incident["dumpsys"].get(command, "")


class _FixtureArgs:
    target = "com.northwind.tickets"
    harness_package = "com.pct.intentharness"
    harness_apk = None
    apk = None
    apksigner = None


def _incident():
    return json.load(open(FIXTURE, encoding="utf-8"))


def _record_from(incident, caller, chains):
    """The fixture's run record, carrying every field the nine need except the caller's.

    The certificates are the fixture's, because this fixture is about who the chains
    name and not about what the APKs are signed with; a gap there would refuse the
    claim for the wrong reason and hide the one under test.
    """
    record = full_record()
    record["probe"]["component"] = incident["component"]
    certificates = {key: record["probe"]["caller"][key] for key in
                    ("harness_certificate_sha256", "target_certificate_sha256",
                     "certificates_differ", "uids_differ")}
    record["probe"]["caller"] = caller
    # The fixture is about who the chains name; the certificates are the sample's, so a
    # gap there cannot be the reason the claim is refused.
    record["probe"]["caller"].update(certificates)
    record["probe"]["caller_chains"] = chains
    return record


def test_a_launcher_record_is_a_contradiction_and_not_the_caller():
    """The dry run's own answer: the record names the launcher, and is refused."""

    incident = _incident()
    device = _FixtureDevice(incident)
    expected = incident["expected"]["known_uid"]

    lines, window = survey.log_window("\n".join(incident["logcat_epoch"]),
                                      incident["send_started_at"],
                                      incident["send_answered_at"])
    logcat_chain = survey.caller_chain_from_logcat(device, incident["component"],
                                                   lines, window)
    dumpsys_chain = survey.calling_from_dumpsys(
        device, incident["component"], expect_uid=incident["harness_uid"],
        taken_at=incident["send_answered_at"])
    chains = survey.chains_with_agreement(logcat_chain, dumpsys_chain)
    caller = survey.caller_block(device, _FixtureArgs(), {}, chains=chains)

    assert logcat_chain["uid"] == expected["logcat_uid"]
    assert dumpsys_chain["present"] is expected["dumpsys_present"]
    assert dumpsys_chain["uid"] is expected["dumpsys_uid"]
    assert dumpsys_chain["source"] is expected["dumpsys_source"]
    # The wrong record is kept, with both sides named, rather than dropped.
    assert len(dumpsys_chain["contradictions"]) == 1
    contradiction = dumpsys_chain["contradictions"][0]
    assert contradiction["command"] == expected["contradiction_command"]
    assert contradiction["uid"] == expected["contradiction_uid"]
    assert contradiction["package"] == expected["contradiction_package"]
    assert "mCallingUid=u0a152" in "\n".join(contradiction["raw"])
    assert (chains["disagree"] is not None) is expected["chains_disagree"]

    # The gap one level down reaches the caller block instead of stopping there.
    assert caller["unobserved"], caller["unobserved"]
    assert any("probe.caller_chains.dumpsys" in reason for reason in caller["unobserved"])

    record = _record_from(incident, caller, chains)
    gaps = proof_pack.caller_gaps(record)
    assert any("probe.caller_chains.dumpsys.uid" in gap for gap in gaps), gaps
    verdict = proof_pack.judge(claim(), links_with(record))
    assert verdict["verdict"] == expected["verdict"], verdict


def test_a_launcher_record_is_refused_when_no_uid_was_read_at_capture():
    """The worse answer, and the one the pack must refuse: two chains, two callers.

    Nothing else in the record is missing. Every field of the nine is present, the
    caller block carries the harness's uid from PackageManager, and the only thing
    wrong is that the two chains describe different callers. If that is not enough to
    refuse the claim, the record can carry a claim about the launcher.
    """

    incident = _incident()
    device = _FixtureDevice(incident)
    expected = incident["expected"]["uid_unread_at_capture"]

    lines, window = survey.log_window("\n".join(incident["logcat_epoch"]),
                                      incident["send_started_at"],
                                      incident["send_answered_at"])
    logcat_chain = survey.caller_chain_from_logcat(device, incident["component"],
                                                   lines, window)
    # The moment the record was taken, and the package manager had not answered yet.
    device.answers_package_manager = False
    expect_uid = survey.package_uid(device, incident["harness_package"])
    assert expect_uid is None
    dumpsys_chain = survey.calling_from_dumpsys(
        device, incident["component"], expect_uid=expect_uid,
        taken_at=incident["send_answered_at"])
    device.answers_package_manager = True

    chains = survey.chains_with_agreement(logcat_chain, dumpsys_chain)
    caller = survey.caller_block(device, _FixtureArgs(), {}, chains=chains)

    # No expected uid is not a wildcard: the launcher's record is not accepted, and the
    # refusal says why rather than becoming "no evidence exists".
    assert dumpsys_chain["present"] is expected["dumpsys_present"]
    assert dumpsys_chain["uid"] is expected["dumpsys_uid"]
    assert dumpsys_chain["refusal"]["class"] == expected["refusal"]
    assert (chains["disagree"] is not None) is expected["chains_disagree"]
    assert "no uid was expected for this send" in dumpsys_chain["unobserved"]
    assert logcat_chain["uid"] == incident["harness_uid"]
    assert caller["harness_uid"] == incident["harness_uid"]
    assert caller["unobserved"], caller["unobserved"]
    assert any("probe.caller_chains.dumpsys" in reason for reason in caller["unobserved"])

    record = _record_from(incident, caller, chains)
    gaps = proof_pack.caller_gaps(record)
    assert gaps and any(gap.startswith(expected["reason_names"]) for gap in gaps), gaps
    verdict = proof_pack.judge(claim(), links_with(record))
    assert verdict["verdict"] == expected["verdict"], verdict
    assert expected["reason_names"] in verdict["reason"], verdict["reason"]


APPROVED_SENTENCE = (
    "no record naming com.northwind.tickets.share.ShareReceiverActivity carried the "
    "calling uid this send came from (uid 10168, from the logcat chain): dumpsys activity "
    "names com.northwind.tickets.share.ShareReceiverActivity but carries no mCallingUid; "
    "also no line naming com.northwind.tickets.share.ShareReceiverActivity in dumpsys "
    "activity recents; no line naming "
    "com.northwind.tickets.share.ShareReceiverActivity in dumpsys activity activities")


def test_the_approved_caller_absence_sentence_is_pinned_verbatim():
    """The wording a reviewer approved, character for character.

    A golden string, not a set of substring checks: the sentence names the uid the send
    came from and the chain that read it, leads with the command that named the component
    but carried no mCallingUid, and puts the two commands that never saw the component
    after "also". A future change to any of that has to fail here and be argued for,
    rather than pass a review that only reads the diff.
    """
    component = "com.northwind.tickets.share.ShareReceiverActivity"
    logcat_chain = {"present": True, "uid": "10168", "package": "com.pct.intentharness"}
    dumpsys_chain = {
        "present": False, "uid": None, "package": None, "unobserved": None,
        "attempts": [
            {"command": "dumpsys activity recents", "found": False,
             "unobserved": "no line naming %s in dumpsys activity recents" % component},
            {"command": "dumpsys activity activities", "found": False,
             "unobserved": "no line naming %s in dumpsys activity activities" % component},
            {"command": "dumpsys activity", "found": False,
             "unobserved": "dumpsys activity names %s but carries no mCallingUid" % component},
        ],
    }
    chains = survey.chains_with_agreement(logcat_chain, dumpsys_chain, component=component)
    assert chains["dumpsys"]["unobserved"] == APPROVED_SENTENCE


def test_no_duplicate_import_from_lines_in_this_file():
    """A narrow gate: duplicate `from x import y` statements in this file, and nothing else.

    It does not catch a duplicated plain `import x`, and it does not catch an unused
    import - so it is not a lint substitute. It exists because CI runs pytest and the
    sample build and no F401/F811 check, and because fourteen copies of one import line
    accumulated here and a hand-reviewed patch carried a duplicate. For that one shape,
    it is the gate: it fails the moment a `from ... import ...` line appears twice.
    """
    import ast

    source = open(os.path.abspath(__file__), encoding="utf-8").read()
    tree = ast.parse(source)
    counts = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            names = ", ".join(alias.name for alias in node.names)
            key = "%s: %s" % (node.module, names)
            counts[key] = counts.get(key, 0) + 1
    duplicates = {key: count for key, count in counts.items() if count > 1}
    assert duplicates == {}, duplicates
    import re

    module_level = re.findall(r"(?m)^from engine import mobile_intent_survey as survey\b",
                              source)
    assert len(module_level) == 1, module_level


def test_an_unknown_component_with_a_known_uid_runs_the_search_and_matches_nothing():
    """component=None is its own state: the search runs, nothing can match, nothing crashes.

    This is the case the uid-absent gate does not cover: a uid is known, so the read goes
    ahead, and with no component named no line can match it. The record has to show that
    the search happened rather than that it was skipped.
    """
    class _Recorder:
        def __init__(self):
            self.asked = []

        def shell(self, command, timeout=None):
            self.asked.append(command)
            return 0, "  * ActivityRecord{abc u0 com.example/.Share t1}\n    mCallingUid=10168\n"

    device = _Recorder()
    block = survey.calling_from_dumpsys(device, None, expect_uid="10168")
    assert len(device.asked) == 3
    assert block["present"] is False
    assert block["uid"] is None
    assert "refusal" not in block
    assert len(block["attempts"]) == 3
    assert all(not attempt["found"] for attempt in block["attempts"])
    assert "no ActivityManager record of the caller" in block["unobserved"]
    assert "uid 10168, from the package manager" in block["unobserved"]
    assert "None" not in block["unobserved"]


def test_a_captured_record_is_reused_only_when_it_is_this_send():
    """No exception for a missing timestamp, a different component or a different uid."""
    captured_ok = {"source": "dumpsys activity activities", "uid": "10168",
                   "component": "com.example/.Share", "taken_at": 100.0, "present": True}

    class _Unasked:
        def shell(self, command, timeout=None):
            raise AssertionError("a bound record should have been reused")

    assert survey.calling_at_send_end(_Unasked(), "com.example/.Share", "10168",
                                      100.5, sent_at=99.0, captured=captured_ok) is captured_ok

    for label, captured in (
            ("no timestamp", {"source": "dumpsys activity activities", "uid": "10168",
                              "component": "com.example/.Share", "present": True}),
            ("another component", dict(captured_ok, component="com.example/.Other")),
            ("another uid", dict(captured_ok, uid="10167")),
            ("taken before the send", dict(captured_ok, taken_at=50.0)),
            ("taken after the answer", dict(captured_ok, taken_at=200.0))):
        class _Fresh:
            def __init__(self):
                self.asked = []

            def shell(self, command, timeout=None):
                self.asked.append(command)
                return 0, ""
        device = _Fresh()
        block = survey.calling_at_send_end(device, "com.example/.Share", "10168",
                                          100.5, sent_at=99.0, captured=captured)
        assert block is not captured, label
        assert device.asked, label
        assert block["bound_to"] == {"sent_at": 99.0, "answered_at": 100.5}, label

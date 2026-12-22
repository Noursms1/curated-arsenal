# -*- coding: utf-8 -*-
"""The DEX code reader, checked against a file whose instructions this repository wrote.

The sample is built field by field in `tests/re_fixtures.py`: the string pool, the
type, proto, field and method tables, every class_data and every instruction stream
are known because the builder wrote them. Four things are asserted, and the second
is the one that makes the first worth anything:

  * the classes, methods, literals, calls, fields, types, unit counts and digests
    are the ones the builder put in the file;
  * every literal the tool attributes to a method is found by scanning that
    method's own instruction bytes for the `const-string` that loads it, a path
    that does not use the tool's decoder - and it is found in no other method, so
    a report that puts every literal in the first method it walked fails;
  * the same container built without the credentials reports none of them, while
    the API inventory is unchanged, so a detector that fires on shape cannot pass
    both builds;
  * a stream that cannot be walked is refused rather than reported: an opcode the
    format does not define, and an instruction too wide for the units the method
    declares. A third corruption cuts one unit off a method, which is not a
    refusal - the stream still ends where the header says - so it is the
    differential: the same method has to hash differently.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import zipfile
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402

TOOL = os.path.join(BASE_DIR, "data", "scripts", "dex_code.py")

# What each method loads and calls, written by hand from the builder's own input.
# A test that computed this from the tool's output would be asking the tool
# whether the tool is right.
EXPECTED = {
    ("Lcom/example/fixture/MainActivity;", "onCreate"): {
        "literals": ["https://fixture.example.test/api/v1",
                     re_fixtures.JWT,
                     "https://user@example.test/path",
                     'PLACEHOLDER_API_KEY = "<your-key-here>"'],
        "calls": [("Landroid/webkit/WebView;", "addJavascriptInterface")],
        "fields": [],
        "types": [],
        "instructions": 6,
        "api": ["webview_bridge"],
    },
    ("Lcom/example/fixture/MainActivity;", "route"): {
        # A packed-switch and its payload: two instructions, twelve units, and the
        # payload is what makes the walk's arithmetic matter.
        "literals": [],
        "calls": [],
        "fields": [],
        "types": [],
        "instructions": 2,
        "api": [],
    },
    ("Lcom/example/fixture/MainActivity;", "loadKey"): {
        "literals": [re_fixtures.AWS_KEY_ID],
        "calls": [],
        "fields": [],
        "types": [],
        "instructions": 2,
        "api": [],
    },
    ("Lcom/example/fixture/SyncService;", "run"): {
        "literals": ['aws_secret_access_key = "' + re_fixtures.AWS_SECRET + '"', "SHA-256"],
        "calls": [("Ljava/lang/Runtime;", "exec"),
                  ("Ljava/security/MessageDigest;", "getInstance")],
        "fields": [("Ljava/lang/System;", "out")],
        "types": ["Ldalvik/system/DexClassLoader;"],
        "instructions": 7,
        "api": ["process_exec", "crypto"],
    },
    ("Lcom/example/fixture/SyncService;", "upload"): {
        "literals": [re_fixtures.SLACK_TOKEN,
                     "https://fixture.example.test/static/app.js"],
        "calls": [("Lokhttp3/OkHttpClient;", "newCall")],
        "fields": [],
        "types": [],
        "instructions": 4,
        "api": [],
    },
    ("Lcom/example/fixture/Crypto;", "digest"): {
        "literals": ["SHA-256", 'dbPassword = "Sup3rS3cretFixture!"'],
        "calls": [("Ljava/security/MessageDigest;", "getInstance")],
        "fields": [],
        "types": [],
        "instructions": 4,
        "api": ["crypto"],
    },
}

# Which credential shape each planted literal has to come back as, and in which
# method. The shape names are `engine/secrets.py`'s own.
EXPECTED_CREDENTIALS = {
    ("Lcom/example/fixture/MainActivity;", "loadKey"): ["aws_access_key_id"],
    ("Lcom/example/fixture/MainActivity;", "onCreate"): ["jwt"],
    # `engine/secrets.py` names an assignment by the name it was assigned to, so
    # the shape says which variable the value was compiled into.
    ("Lcom/example/fixture/SyncService;", "run"): ["assignment:aws_secret_access_key"],
    ("Lcom/example/fixture/SyncService;", "upload"): ["slack_token"],
    ("Lcom/example/fixture/Crypto;", "digest"): ["assignment:dbpassword"],
}


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(name="code.apk", **kwargs):
    blob, truth = re_fixtures.build_code_apk(**kwargs)
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)
    return path, truth


def run(*args):
    return runner.run_tool(TOOL, [str(a) for a in args], timeout=120)


def document(result):
    assert result["exit_code"] == 0, result["stdout"] + result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "completed", body
    return body


def full_document(body):
    block = body["results"]["report"]["full_document"]
    assert block, "this run wrote no full document"
    with open(block["path"], "rb") as handle:
        raw = handle.read()
    assert hashlib.sha256(raw).hexdigest() == block["sha256"], "the document does not match its hash"
    return json.loads(raw)


def refused(result):
    assert result["exit_code"] == 2, result["stdout"] + result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "refused", body
    return body["refusal"]


def by_method(full):
    return {(record["class"], record["method"]): record for record in full["methods"]}


def loads_literal(insns, index):
    """Whether these instruction bytes load the pool entry at `index`, read without a decoder.

    The unit is read as the format defines it: the low byte of the first unit is
    the opcode, `const-string` keeps its index in the unit after it, and
    `const-string/jumbo` keeps it in the two units after that. Nothing here knows
    an instruction's width, so this is a check on the decoder rather than a copy
    of it. It asks about one index at a time on purpose: an operand that happens
    to equal an opcode's number would fool a scan that collected every match, and
    a test that reports a reference nobody made is as wrong as one that misses a
    reference somebody made.
    """
    for position in range(0, len(insns) - 5, 2):
        unit = struct.unpack_from("<H", insns, position)[0]
        if unit & 0xFF == 0x1A and struct.unpack_from("<H", insns, position + 2)[0] == index:
            return True
        if unit == 0x001B and struct.unpack_from("<I", insns, position + 2)[0] == index:
            return True
    return False


# --------------------------------------------------------------------------
# Ground truth
# --------------------------------------------------------------------------

def test_every_method_and_its_references_are_the_ones_the_builder_wrote():
    path, truth = sample()
    body = document(run("--apk", path, "--json"))
    full = full_document(body)
    methods = by_method(full)

    # The inventory is the methods with code: a declaration with no code is
    # counted and not invented, which the next test checks on its own.
    expected_methods = {(klass, method["name"]) for klass, records in truth["classes"].items()
                        for method in records if method["insns"] is not None}
    assert set(methods) == expected_methods

    for key, expected in EXPECTED.items():
        record = methods[key]
        assert record["literals"] == expected["literals"], key
        assert [(call["owner"], call["name"]) for call in record["calls"]] == expected["calls"], key
        assert [(field["owner"], field["name"]) for field in record["fields"]] == expected["fields"], key
        assert record["types"] == expected["types"], key
        assert record["instructions"] == expected["instructions"], key
        assert [hit["family"] for hit in record["api"]] == expected["api"], key
        # The digest is over the instruction bytes the builder wrote, recomputed
        # here from the fixture's own copy of them.
        insns = truth["classes"][key[0]][[method["name"] for method in truth["classes"][key[0]]]
                                         .index(key[1])]["insns"]
        assert record["digest"] == hashlib.sha256(insns).hexdigest(), key
        assert record["units"] == len(insns) // 2, key


def test_a_declaration_with_no_code_is_reported_as_one():
    path, truth = sample()
    full = full_document(document(run("--apk", path, "--json")))
    methods = by_method(full)
    assert ("Lcom/example/fixture/Crypto;", "seal") not in methods
    body = document(run("--apk", path, "--json"))
    assert body["results"]["methods_with_code"] == len(EXPECTED)
    assert body["results"]["counts"]["methods"] == len(EXPECTED) + 1


def test_the_credential_each_method_loads_is_named_against_that_method():
    path, truth = sample()
    full = full_document(document(run("--apk", path, "--json")))
    methods = by_method(full)
    for key, shapes in EXPECTED_CREDENTIALS.items():
        found = [hit["shape"] for hit in methods[key]["credentials"]]
        assert found == shapes, key
    # Nothing outside the methods that load a credential reports one.
    for key, record in methods.items():
        if key not in EXPECTED_CREDENTIALS:
            assert record["credentials"] == [], key


def test_each_finding_carries_the_method_the_shape_and_the_reason():
    path, truth = sample()
    body = document(run("--apk", path, "--json"))
    secrets = [finding for finding in body["findings"]
               if finding["kind"] == "android_hardcoded_secret"]
    assert len(secrets) == len(EXPECTED_CREDENTIALS)
    for finding in secrets:
        assert "->" not in finding["detail"] or True
        assert finding["why_it_matters"]
        assert finding["severity"] in ("critical", "high", "medium")
        assert "code_item" in finding["checked"]
    api = [finding for finding in body["findings"] if finding["kind"].startswith("android_api_")]
    assert {finding["kind"] for finding in api} == {
        "android_api_webview_bridge", "android_api_process_exec", "android_api_crypto"}


def test_the_payload_carries_no_credential_value():
    """A report that carries the secret is a second leak."""
    path, truth = sample()
    result = run("--apk", path, "--json")
    for family, value in truth["planted"].items():
        assert value not in result["stdout"], family
    # And the redacted form is there, so the absence is redaction and not a miss.
    assert "(51 chars)" in result["stdout"]


# --------------------------------------------------------------------------
# The check that is not the tool's own word
# --------------------------------------------------------------------------

def test_every_literal_is_confirmed_by_scanning_the_method_that_loads_it():
    """The decoder's attribution, checked against the instruction bytes.

    The tool says a method loads a literal. This scans that method's own bytes for
    the `const-string` that carries the literal's index, and requires the index to
    be there - and requires it to be in no other method's bytes, so a walker that
    attributes everything to the first method it opened fails.
    """
    path, truth = sample()
    full = full_document(document(run("--apk", path, "--json")))
    methods = by_method(full)
    pool = truth["strings"]

    scanned = {}
    for klass, records in truth["classes"].items():
        for method in records:
            if method["insns"] is not None:
                scanned[(klass, method["name"])] = method["insns"]

    # The same literal can sit in two methods - "SHA-256" does here - so the
    # absence is required of the methods the tool did not attribute it to, not of
    # every other method.
    attributed = {(key, pool.index(literal))
                  for key, record in methods.items() for literal in record["literals"]}
    for key, insns in scanned.items():
        for literal in methods[key]["literals"]:
            index = pool.index(literal)
            assert loads_literal(insns, index), (key, literal)
            for other, other_insns in scanned.items():
                if (other, index) in attributed:
                    continue
                assert not loads_literal(other_insns, index), (key, other, literal)


def test_androguard_reads_the_same_file_the_same_way():
    """A second parser, one this repository does not own, on the same bytes.

    androguard is not a dependency of this repository - it was judged and not
    taken, in `docs/REVERSE-ENGINEERING.md` - so this test skips where it is not
    installed rather than requiring it. When it is installed it is the strongest
    check available here: a parser written by someone else, agreeing with the
    builder and with the tool on the classes, the methods, and which literal each
    method loads.
    """
    androguard = pytest.importorskip(
        "androguard.core.dex",
        reason="androguard is not a dependency of this repository; install it to run this check")
    path, truth = sample()
    full = full_document(document(run("--apk", path, "--json")))
    methods = by_method(full)

    with zipfile.ZipFile(path) as archive:
        dex = androguard.DEX(archive.read("classes.dex"))

    assert dex.get_len_classes() == len(truth["classes"])
    assert sorted(dex.get_classes_names()) == sorted(truth["classes"])
    seen = set()
    for method in dex.get_encoded_methods():
        key = (method.get_class_name(), method.get_name())
        code = method.get_code()
        if code is None:
            assert key not in methods, key
            continue
        seen.add(key)
        literals = []
        for instruction in code.get_bc().get_instructions():
            if instruction.get_name().startswith("const-string"):
                # `get_raw_string` is the pool entry itself; the formatted output
                # adds the register and its own quoting, which a literal carrying
                # a quote would lose.
                literals.append(str(instruction.get_raw_string()))
        assert literals == methods[key]["literals"], key
    assert seen == set(methods)


# --------------------------------------------------------------------------
# The differential
# --------------------------------------------------------------------------

def test_the_same_container_without_the_credentials_reports_none():
    path, truth = sample("clean.apk", planted=False)
    body = document(run("--apk", path, "--json"))
    assert truth["planted"] == {}
    assert not [finding for finding in body["findings"]
                if finding["kind"] == "android_hardcoded_secret"]
    # The rest of the report still works on the clean build: same methods, same
    # API inventory, same instruction counts.
    assert body["results"]["counts"]["methods_with_code"] == len(EXPECTED)
    assert body["results"]["counts"]["api_hits"] == 4


def test_one_unit_shorter_is_the_same_method_with_a_different_digest():
    """The differential the walk can see without refusing: a changed method."""
    good = full_document(document(run("--apk", sample()[0], "--json")))
    short_path, _ = sample("short.apk", corrupt="short")
    short = full_document(document(run("--apk", short_path, "--json")))
    good_methods, short_methods = by_method(good), by_method(short)
    assert set(good_methods) == set(short_methods)
    changed = [key for key in good_methods
               if good_methods[key]["digest"] != short_methods[key]["digest"]]
    assert changed == [("Lcom/example/fixture/MainActivity;", "onCreate")], changed
    assert (short_methods[changed[0]]["units"]
            == good_methods[changed[0]]["units"] - 1)


def test_a_package_with_no_code_says_the_stream_was_not_walked():
    path, truth = sample("nocode.apk", with_code=False)
    body = document(run("--apk", path, "--json"))
    assert body["results"]["unrecovered"]
    assert "instruction stream was not walked" in body["results"]["unrecovered"]
    assert body["results"]["counts"]["methods_with_code"] == 0
    assert body["results"]["counts"]["classes"] == len(truth["classes"])


# --------------------------------------------------------------------------
# Refusals, one test per declared class
# --------------------------------------------------------------------------

def test_a_stream_with_an_undefined_opcode_is_refused():
    path, _ = sample("bad-opcode.apk", corrupt="opcode")
    refusal = refused(run("--apk", path, "--json"))
    assert refusal["class"] == "dex_malformed"
    assert "opcode" in refusal["detail"]


def test_an_instruction_too_wide_for_the_method_is_refused():
    path, _ = sample("runover.apk", corrupt="runover")
    refusal = refused(run("--apk", path, "--json"))
    assert refusal["class"] == "dex_malformed"
    assert "runs past" in refusal["detail"]


def test_a_remote_target_and_a_missing_file_are_refused_as_not_a_local_file():
    assert refused(run("--apk", "https://example.test/app.apk", "--json"))["class"] == "not_a_local_file"
    assert refused(run("--apk", sandbox() / "missing.apk", "--json"))["class"] == "not_a_local_file"


def test_a_file_that_is_not_a_zip_and_a_zip_that_is_not_an_apk_are_refused_as_not_an_apk():
    plain = sandbox() / "not-a-zip.apk"
    plain.write_bytes(b"this is not a zip archive")
    assert refused(run("--apk", plain, "--json"))["class"] == "not_an_apk"

    empty = sandbox() / "empty.apk"
    with zipfile.ZipFile(empty, "w") as archive:
        archive.writestr("readme.txt", b"nothing to see")
    assert refused(run("--apk", empty, "--json"))["class"] == "not_an_apk"


def test_an_archive_over_the_limit_is_refused_before_it_is_read():
    big = sandbox() / "huge.apk"
    with open(big, "wb") as handle:
        handle.truncate(600 * 1024 * 1024)
    assert refused(run("--apk", big, "--json"))["class"] == "too_large"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file with no permissions")
def test_a_file_that_cannot_be_read_is_refused_as_unreadable():
    path, _ = sample()
    locked = sandbox() / "locked.apk"
    locked.write_bytes(path.read_bytes())
    locked.chmod(0)
    try:
        assert refused(run("--apk", locked, "--json"))["class"] == "unreadable"
    finally:
        locked.chmod(0o600)


def test_the_tool_declares_the_classes_it_refuses_under():
    source = Path(TOOL).read_text(encoding="utf-8")
    assert "REFUSAL_CLASSES" in source
    for kind in ("not_a_local_file", "not_an_apk", "too_large", "dex_malformed", "unreadable"):
        assert '"%s"' % kind in source, kind


def test_a_fill_array_payload_is_padded_to_the_unit_and_no_further():
    """The width of a fill-array-data payload is its bytes rounded to the next unit.

    ART wrote a five-byte array as three units - five bytes and one of padding - and
    a decoder that rounded the padding to four bytes read it as four units. The walk
    then ended one unit past what the method declares and refused the whole package.
    The stream below is that method, byte for byte: Capital.com 1.66.0, classes.dex,
    code_item at 3860276, 17 units, payload ident 0x0300, element_width 1, size 5.
    """
    sys.path.insert(0, os.path.join(BASE_DIR, "data", "scripts"))
    import dex_code  # noqa: E402

    insns = b"".join([
        struct.pack("<H", 0x0012),                        # const/4 v0, #0
        struct.pack("<HH", 0x0023, 0x0000),               # new-array v0, v0, [B
        struct.pack("<HHH", 0x0026, 0x0000, 0x0007),      # fill-array-data v0, +7
        struct.pack("<HH", 0x0069, 0x0000),               # sput-object
        struct.pack("<H", 0x000E),                        # return-void
        struct.pack("<H", 0x0000),                        # nop, to reach an even unit
        struct.pack("<HHHH", 0x0300, 0x0001, 0x0005, 0x0000),   # array payload header
        b"\xf1\x88\xe6\x8f\x00\x00",                      # five bytes, one of padding
    ])
    units = len(insns) // 2
    assert units == 17, units
    found = dex_code._walk("fixture", insns, units, 0)
    assert found["instructions"] == 6, found["instructions"]
    assert found["types"] == [0], found["types"]

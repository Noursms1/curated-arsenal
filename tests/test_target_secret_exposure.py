# -*- coding: utf-8 -*-
"""A credential is the target's only when the target served the bytes."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts", "target_secret_exposure.py")


def test_the_self_test_passes():
    done = subprocess.run([sys.executable, TOOL, "--self-test"],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    payload = json.loads(done.stdout)
    assert "third-party provenance" in payload["results"]["checks"]


def test_it_reuses_the_engine_rather_than_reimplementing_the_shapes():
    source = open(TOOL, encoding="utf-8").read()
    assert "from engine import secrets as secrets_engine" in source
    assert "secrets_engine.scan_text" in source and "secrets_engine.scan_paths" in source
    assert "SHAPES = (" not in source, "the shapes live in engine/secrets.py, not here"


def test_the_catalogue_has_one_password_strength_tool_not_two():
    tools = {t["id"]: t for t in json.load(
        open(os.path.join(ROOT, "data", "tools.json"), encoding="utf-8"))["tools"]}
    assert tools["pwd_strength_analyzer1"]["deprecated"] is True
    assert tools["pwd_strength_analyzer1"]["replaced_by"] == "password_strength_analyzer"
    assert tools["password_strength_analyzer"]["deprecated"] is False
    assert tools["target_secret_exposure"]["deprecated"] is False


def test_every_new_capability_says_what_it_cannot_do():
    sys.path.insert(0, ROOT)
    from engine.sources import whattotest
    for name in ("chain", "malware", "password_hash", "osint", "access_control", "secrets"):
        spec = whattotest.CAPABILITIES[name]
        assert spec.get("why") and spec.get("can_say") and spec.get("limit"), name
        assert len(spec["limit"]) > 40, "a limit is a sentence, not a word: %s" % name

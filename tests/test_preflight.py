# -*- coding: utf-8 -*-
"""The pre-push checks: each one fires on the input that cost a run, and only on it.

A check that has never been seen to fire is not a check, so every case here has two
faces: the input the rule refuses, and the input it passes. `docs/CI-LESSONS.md` is
the record of why each one exists.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import preflight  # noqa: E402

# scripts/preflight.py shares its name with engine/preflight.py, so it is loaded from
# its path rather than imported by name: the command and the module are two files.
_spec = importlib.util.spec_from_file_location(
    "preflight_cli", os.path.join(ROOT, "scripts", "preflight.py"))
preflight_cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(preflight_cli)

WORKFLOWS = os.path.join(ROOT, ".github", "workflows")

EMULATOR_STEP = """\
jobs:
  boot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Boot headless emulator and install the fixture
        uses: reactivecircus/android-emulator-runner@v2
        with:
          api-level: 30
          arch: x86_64
%s
"""


def _workflow(script_block):
    return EMULATOR_STEP % script_block


# --------------------------------------------------------------------------
# 1. A workflow `script:` input is one line
# --------------------------------------------------------------------------
def test_a_loop_written_inline_is_refused_with_its_line():
    text = _workflow(
        "          script: |\n"
        "            for i in 1 2 3; do\n"
        "              echo $i\n"
        "            done\n"
    )
    findings = preflight.scan_workflow_text(text, name="bad.yml")
    assert len(findings) == 1
    assert findings[0]["kind"] == "multiline_script"
    assert findings[0]["lines"] == 3
    assert "one line at a time" in findings[0]["detail"]
    assert "scripts/" in findings[0]["detail"]


def test_a_script_that_calls_a_file_is_accepted():
    text = _workflow("          script: bash scripts/emulator_capability_check.sh\n")
    assert preflight.scan_workflow_text(text, name="good.yml") == []


def test_a_single_line_block_scalar_is_accepted():
    text = _workflow("          script: |\n            bash scripts/grab_launch_probe.sh\n")
    assert preflight.scan_workflow_text(text, name="good.yml") == []


def test_escaped_newlines_in_a_quoted_script_are_refused():
    text = _workflow('          script: "adb install x\\nadb shell am start y"\n')
    findings = preflight.scan_workflow_text(text, name="bad.yml")
    assert len(findings) == 1 and "escaped newlines" in findings[0]["detail"]


def test_a_multiline_script_under_another_action_is_not_this_rule():
    """The rule is about the action that splits lines, not about every `script:` key."""
    text = (
        "jobs:\n"
        "  other:\n"
        "    steps:\n"
        "      - uses: some/other-action@v1\n"
        "        with:\n"
        "          script: |\n"
        "            one\n"
        "            two\n"
    )
    assert preflight.scan_workflow_text(text, name="other.yml") == []


def test_the_repository_workflows_pass_the_check():
    """The check applied to this repository: it runs in CI, so a regression fails there."""
    paths = sorted(os.path.join(WORKFLOWS, name) for name in os.listdir(WORKFLOWS))
    record = preflight.workflow_scripts(paths)
    assert record["state"] == preflight.OK, record["findings"]


def test_no_workflow_named_is_unknown_not_a_pass():
    assert preflight.workflow_scripts([])["state"] == preflight.UNKNOWN


# --------------------------------------------------------------------------
# 2. No run for this ref is still queued or in progress
# --------------------------------------------------------------------------
def test_a_queued_run_refuses_the_push_and_names_it():
    runs = [{"status": "queued", "html_url": "https://github.com/o/r/actions/runs/1",
             "head_sha": "0123456789abcdef"}]
    record = preflight.push_series(runs)
    assert record["state"] == preflight.REFUSED
    assert "https://github.com/o/r/actions/runs/1" in record["detail"]
    assert "cancels the pending one" in record["detail"]


def test_a_running_run_refuses_the_push_too():
    assert preflight.push_series([{"status": "in_progress"}])["state"] == preflight.REFUSED


def test_a_finished_series_is_accepted():
    runs = [{"status": "completed", "conclusion": "success"},
            {"status": "completed", "conclusion": "failure"}]
    assert preflight.push_series(runs)["state"] == preflight.OK


def test_an_unreadable_series_is_unknown_not_a_pass():
    assert preflight.push_series(None)["state"] == preflight.UNKNOWN


def test_the_runs_are_fetched_for_the_branch_the_ref_names():
    seen = {}

    def fetch(url, headers):
        seen["url"] = url
        seen["auth"] = headers.get("Authorization")
        return 200, {}, b'{"workflow_runs": [{"status": "completed"}]}'

    runs = preflight.fetch_runs(fetch, "o/r", "refs/heads/main", "tok")
    assert runs == [{"status": "completed"}]
    assert "branch=main" in seen["url"]
    assert seen["auth"] == "Bearer tok"


# --------------------------------------------------------------------------
# 3. The token carries what a workflow path needs
# --------------------------------------------------------------------------
def _fetch_returning(status, headers=None, body=b""):
    def fetch(_url, _headers):
        return status, headers or {}, body
    return fetch


def test_a_403_on_the_workflow_path_is_refused_and_names_the_permission():
    fetch = _fetch_returning(403, {"x-accepted-github-permissions": "workflows=write"},
                             b'{"message": "Resource not accessible by personal access token"}')
    record = preflight.token_permission(fetch, "o/r", "tok")
    assert record["state"] == preflight.REFUSED
    assert "workflows=write" in record["detail"]


def test_a_classic_token_without_the_workflow_scope_is_refused():
    fetch = _fetch_returning(200, {"x-oauth-scopes": "repo, read:org"})
    record = preflight.token_permission(fetch, "o/r", "tok")
    assert record["state"] == preflight.REFUSED
    assert "workflow" in record["detail"]


def test_a_classic_token_with_the_workflow_scope_is_accepted():
    fetch = _fetch_returning(200, {"x-oauth-scopes": "repo, workflow"})
    assert preflight.token_permission(fetch, "o/r", "tok")["state"] == preflight.OK


def test_a_fine_grained_token_is_unknown_not_a_pass():
    """No read endpoint reports a fine-grained token's Workflows permission."""
    record = preflight.token_permission(_fetch_returning(200), "o/r", "tok")
    assert record["state"] == preflight.UNKNOWN
    assert "proven only by a push" in record["detail"]


def test_no_token_is_unknown_not_a_pass():
    record = preflight.token_permission(_fetch_returning(200), "o/r", None)
    assert record["state"] == preflight.UNKNOWN
    assert "GITHUB_TOKEN" in record["detail"]


def test_a_404_is_a_permission_answer_for_a_fine_grained_token():
    assert preflight.token_permission(_fetch_returning(404), "o/r", "tok")["state"] == \
        preflight.REFUSED


def test_a_network_failure_is_unknown():
    def fetch(_url, _headers):
        raise OSError("no route to host")
    assert preflight.token_permission(fetch, "o/r", "tok")["state"] == preflight.UNKNOWN


# --------------------------------------------------------------------------
# 4. Every native ABI in a package is one the device advertises
# --------------------------------------------------------------------------
def test_an_arm64_only_package_on_an_x86_64_emulator_is_refused():
    """Grab's package, and the emulator this repository boots."""
    record = preflight.abi_run_path(["arm64-v8a"], "x86_64,x86")
    assert record["state"] == preflight.REFUSED
    assert record["per_abi"] == {"arm64-v8a": "cannot_run"}
    assert "arm64-v8a" in record["detail"] and "x86_64, x86" in record["detail"]
    assert "dlopen" in record["detail"]


def test_a_device_that_advertises_translation_runs_the_same_package():
    record = preflight.abi_run_path(["arm64-v8a"], "x86_64,x86,arm64-v8a")
    assert record["state"] == preflight.OK
    assert record["per_abi"] == {"arm64-v8a": "translated"}


def test_the_devices_own_abi_is_native():
    record = preflight.abi_run_path(["arm64-v8a"], "arm64-v8a,armeabi-v7a")
    assert record["state"] == preflight.OK
    assert record["per_abi"] == {"arm64-v8a": "native"}


def test_one_runnable_abi_is_enough():
    record = preflight.abi_run_path(["arm64-v8a", "x86_64"], "x86_64,x86")
    assert record["state"] == preflight.OK
    assert record["per_abi"]["arm64-v8a"] == "cannot_run"
    assert record["per_abi"]["x86_64"] == "native"


def test_a_package_with_no_native_code_runs_anywhere():
    assert preflight.abi_run_path([], "x86_64,x86")["state"] == preflight.OK


def test_no_device_abilist_is_unknown_not_a_pass():
    assert preflight.abi_run_path(["arm64-v8a"], "")["state"] == preflight.UNKNOWN


def test_the_abis_are_read_from_the_packages_own_entries(tmp_path):
    package = tmp_path / "app.apk"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest/>")
        archive.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF")
        archive.writestr("lib/arm64-v8a/libcrypto.so", b"\x7fELF")
    assert preflight.apk_abis(zipfile.ZipFile(package).namelist()) == ["arm64-v8a"]
    record = preflight.apk_abi_check(str(package), "x86_64,x86")
    assert record["state"] == preflight.REFUSED
    assert record["package"] == str(package)


def test_a_file_that_is_not_a_package_is_unknown(tmp_path):
    plain = tmp_path / "notes.txt"
    plain.write_text("not a zip", encoding="utf-8")
    assert preflight.apk_abi_check(str(plain), "x86_64")["state"] == preflight.UNKNOWN


# --------------------------------------------------------------------------
# The command: exit codes that keep an unknown out of the pass column
# --------------------------------------------------------------------------
def test_the_command_passes_the_repository_workflows():
    assert preflight_cli.main(["workflows"]) == 0


def test_the_command_exits_one_on_a_refusal(tmp_path):
    package = tmp_path / "app.apk"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF")
    assert preflight_cli.main(["apk-abi", "--apk", str(package),
                               "--abilist", "x86_64,x86"]) == 1


def test_the_command_exits_two_when_a_value_is_not_visible(monkeypatch):
    monkeypatch.delenv("ARSENAL_HACKERONE_HANDLE", raising=False)
    assert preflight_cli.main(["hackerone-identity", "--username", "nsmso"]) == 2

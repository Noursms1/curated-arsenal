"""The checks that decide whether a signed APK from outside CI is this build.

The signing happens off the runner, so these are the rules that stand between a
file somebody handed us and an emulator that installs it: the right commit, the
pinned key, a manifest that matches the file, and content the source actually
produces. Each refusal gets its own exit code because each one tells an operator
something different to do.
"""
import hashlib
import json
import os
import subprocess
import sys
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "verify_signed_sample.py")
CASE = os.path.join(ROOT, "cases", "proof-pack-sample")
SAMPLE = os.path.join(CASE, "sample.apk")
COMMIT = "0123456789abcdef0123456789abcdef01234567"
OTHER_COMMIT = "fedcba9876543210fedcba9876543210fedcba98"


def _run(*args):
    result = subprocess.run([sys.executable, SCRIPT, *args],
                            capture_output=True, text=True, timeout=300)
    return result.returncode, result.stdout + result.stderr


def _digest(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _unsigned_copy(destination, change=None):
    """The sample's content with the signature stripped, as a fresh build would be."""
    change = change or {}
    with zipfile.ZipFile(SAMPLE) as source, zipfile.ZipFile(destination, "w") as target:
        for info in source.infolist():
            if info.filename.upper().startswith("META-INF/"):
                continue
            data = change.get(info.filename, source.read(info.filename))
            target.writestr(info.filename, data)
    return destination


def _certificate(path):
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import verify_signed_sample
    return verify_signed_sample.signer_digests(path)[0]


def _write(path, document):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=1)
    return path


def _signed_manifest(tmp_path, commit=COMMIT, signed=SAMPLE, certificate=None):
    return _write(tmp_path / "signed.json", {
        "schema": "proof-pack-signed/1",
        "source_commit": commit,
        "unsigned": {"name": "northwind-tickets-4.2.1.apk", "sha256": "0" * 64},
        "signed": {"name": "sample.apk", "bytes": os.path.getsize(signed),
                   "sha256": _digest(signed)},
        "certificate_sha256": certificate or _certificate(signed),
        "excluded": ["META-INF/"],
        "toolchain": {"build_tools": "34.0.0", "platform": "android-34"},
    })


def _pinned(tmp_path, certificate=None):
    return _write(tmp_path / "signer.json",
                  {"sha256": certificate or _certificate(SAMPLE)})


def test_entries_leave_the_signature_out_and_keep_the_rest():
    code, out = _run("entries", "--apk", SAMPLE)
    assert code == 0
    assert "AndroidManifest.xml" in out
    assert "classes.dex" in out
    assert "META-INF" not in out


def test_the_unsigned_record_names_the_source_commit_and_every_entry(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"))
    record = str(tmp_path / "unsigned.json")
    code, out = _run("unsigned", "--apk", apk, "--source-commit", COMMIT,
                     "--build-tools", "34.0.0", "--platform", "android-34", "--out", record)
    assert code == 0, out
    document = json.load(open(record))
    assert document["source_commit"] == COMMIT
    assert document["apk"]["sha256"] == _digest(apk)
    assert document["excluded"] == ["META-INF/"]
    assert document["toolchain"] == {"build_tools": "34.0.0", "platform": "android-34"}
    names = {entry["name"] for entry in document["entries"]}
    assert names == {"AndroidManifest.xml", "classes.dex", "resources.arsc"}
    for entry in document["entries"]:
        assert entry["sha256"]


def test_a_signed_build_that_matches_its_source_passes(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"))
    code, out = _run("check", "--signed", SAMPLE,
                     "--manifest", _signed_manifest(tmp_path),
                     "--unsigned", apk, "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path))
    assert code == 0, out
    assert "all equal" in out


def test_a_signed_build_that_does_not_exist_is_refused_as_missing(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"))
    code, out = _run("check", "--signed", str(tmp_path / "absent.apk"),
                     "--manifest", _signed_manifest(tmp_path),
                     "--unsigned", apk, "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path))
    assert code == 2, out
    assert "no signed build for this source" in out


def test_a_signed_build_without_a_manifest_is_refused_as_missing(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"))
    code, out = _run("check", "--signed", SAMPLE,
                     "--manifest", str(tmp_path / "absent.json"),
                     "--unsigned", apk, "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path))
    assert code == 2, out
    assert "nothing to say about which commit" in out


def test_a_signed_build_for_another_commit_is_refused_as_stale(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"))
    code, out = _run("check", "--signed", SAMPLE,
                     "--manifest", _signed_manifest(tmp_path, commit=OTHER_COMMIT),
                     "--unsigned", apk, "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path))
    assert code == 3, out
    assert "stale" in out
    assert OTHER_COMMIT in out and COMMIT in out


def test_a_signed_build_under_another_key_is_refused(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"))
    code, out = _run("check", "--signed", SAMPLE,
                     "--manifest", _signed_manifest(tmp_path),
                     "--unsigned", apk, "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path, certificate="ab" * 32))
    assert code == 4, out
    assert "not signed by the pinned test key" in out


def test_a_manifest_that_does_not_match_the_file_is_refused(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"))
    manifest = _signed_manifest(tmp_path)
    document = json.load(open(manifest))
    document["signed"]["sha256"] = "0" * 64
    _write(manifest, document)
    code, out = _run("check", "--signed", SAMPLE, "--manifest", manifest,
                     "--unsigned", apk, "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path))
    assert code == 6, out
    assert "disagree" in out


def test_content_the_source_does_not_produce_is_refused_and_the_entry_named(tmp_path):
    apk = _unsigned_copy(str(tmp_path / "unsigned.apk"),
                         change={"classes.dex": b"not the dex this source built"})
    code, out = _run("check", "--signed", SAMPLE,
                     "--manifest", _signed_manifest(tmp_path),
                     "--unsigned", apk, "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path))
    assert code == 5, out
    assert "classes.dex" in out
    assert "not the content this source produces" in out


def test_an_unsigned_build_that_is_not_here_is_refused(tmp_path):
    code, out = _run("check", "--signed", SAMPLE,
                     "--manifest", _signed_manifest(tmp_path),
                     "--unsigned", str(tmp_path / "absent.apk"), "--source-commit", COMMIT,
                     "--signer", _pinned(tmp_path))
    assert code == 2, out
    assert "nothing to compare the signed content with" in out


def _proposal_module():
    import importlib.util
    path = os.path.join(ROOT, "scripts", "proof_pack_generated_changes.py")
    spec = importlib.util.spec_from_file_location("proof_pack_generated_changes", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _repo(tmp_path):
    """A git repository with one committed file, and the case directory in it."""
    def run(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True,
                       capture_output=True, text=True)
    run("init", "-q")
    run("config", "user.email", "test@example.com")
    run("config", "user.name", "test")
    (tmp_path / "cases" / "proof-pack-sample" / "out").mkdir(parents=True)
    (tmp_path / "cases" / "proof-pack-sample" / "out" / "proof-pack.md").write_text("pack\n")
    (tmp_path / "README.md").write_text("readme\n")
    run("add", "-A")
    run("commit", "-q", "-m", "start")
    return tmp_path


def test_a_run_that_changed_nothing_proposes_nothing(tmp_path):
    module = _proposal_module()
    code, allowed, refused = module.classify(str(_repo(tmp_path)))
    assert (code, allowed, refused) == (module.NOTHING, [], [])


def test_a_run_that_changed_only_the_generated_files_may_propose_them(tmp_path):
    module = _proposal_module()
    repo = _repo(tmp_path)
    (repo / "cases" / "proof-pack-sample" / "out" / "proof-pack.md").write_text("regenerated\n")
    (repo / "cases" / "proof-pack-sample" / "signed.json").write_text("{}\n")
    code, allowed, refused = module.classify(str(repo))
    assert code == module.OK, (code, allowed, refused)
    assert "cases/proof-pack-sample/signed.json" in allowed
    assert "cases/proof-pack-sample/out/proof-pack.md" in allowed
    assert refused == []


def test_a_change_outside_the_generated_set_is_refused_and_named(tmp_path):
    module = _proposal_module()
    repo = _repo(tmp_path)
    (repo / "cases" / "proof-pack-sample" / "out" / "proof-pack.md").write_text("regenerated\n")
    (repo / "engine").mkdir(exist_ok=True)
    (repo / "engine" / "proof_pack.py").write_text("# not this job's to write\n")
    code, allowed, refused = module.classify(str(repo))
    assert code == module.REFUSED
    assert refused == ["engine/proof_pack.py"]


def test_the_proposal_step_is_scoped_and_guarded():
    """The one write in the workflow proposes generated files and stops."""
    text = open(os.path.join(ROOT, ".github", "workflows",
                             "proof-pack-sample.yml"), encoding="utf-8").read()
    head, _, job = text.partition("jobs:")
    assert "permissions:\n  contents: read" in head
    assert "    permissions:\n      contents: write\n      pull-requests: write" in job
    start = text.index("- name: Propose the generated files in a pull request")
    step = text[start:]
    assert "refs/heads/proof-pack-sample-generated" in step
    script = step
    assert "--force" not in script
    assert "gh pr create" in script
    assert "gh pr merge" not in script
    # A refused pull request is a warning, not a red job: the branch carries the
    # files, and the pipeline must not teach people to ignore red over a convenience.
    refusal = script[script.index("no pull request was opened"):]
    assert "exit 0" in refusal
    assert "::warning" in script
    assert "git push origin main" not in script
    # The step stages nothing by hand any more: the manifest decides what the overlay
    # carries, and scripts/proof_pack_proposal_tree.py applies it over the base tree.
    assert "git add" not in script, "the step stages nothing itself; the manifest does"
    assert "scripts/proof_pack_proposal_tree.py" in script
    for flag in ("--base-tree", "--parent", "--manifest"):
        assert flag in script, flag
    # What the manifest may name is still the generated set, spelled out.
    allowlist = open(os.path.join(ROOT, "scripts", "proof_pack_generated_changes.py"),
                     encoding="utf-8").read()
    for path in ("sample.apk", "signed.json", "observation.json",
                 "cases/proof-pack-sample/out/"):
        assert path in allowlist, path


def test_the_record_check_compares_against_the_committed_copies():
    """A check that reads the files the same job regenerated always passes."""
    text = open(os.path.join(ROOT, ".github", "workflows",
                             "proof-pack-sample.yml"), encoding="utf-8").read()
    step = text[text.index("- name: Say whether the committed pack"):]
    assert "git show HEAD:cases/proof-pack-sample/out/proof-pack.md" in step
    assert "--against" in step
    # Rebuilt from the record in HEAD, not from this run's: the record carries the
    # run's own timestamps, so a rebuild from a new one differs every time.
    assert "committed-observation.json" in step


def test_the_workflow_checks_the_signature_before_it_installs():
    """The order is the property: a file that failed the check never reaches a device."""
    text = open(os.path.join(ROOT, ".github", "workflows",
                             "proof-pack-sample.yml"), encoding="utf-8").read()
    verify_at = text.index("verify_signed_sample.py check")
    emulator_at = text.index("android-emulator-runner")
    assert verify_at < emulator_at


def test_the_workflow_holds_no_signing_key():
    """CI cannot sign, so it cannot be talked into signing something else."""
    text = open(os.path.join(ROOT, ".github", "workflows",
                             "proof-pack-sample.yml"), encoding="utf-8").read()
    body = "\n".join(line for line in text.splitlines()
                     if not line.strip().startswith("#"))
    assert "secrets." not in body
    assert "apksigner sign" not in body
    assert "keystore" not in body.lower()

# -*- coding: utf-8 -*-
"""The committed-secrets gate: the tree, the baseline, and the value it never prints.

The fixtures come first, and each is a case the old `grep` let through or a rule the gate
states: a quoted assignment in a `.py`, a provider shape in an extension the grep did not
read, a tracked `.env`, a baseline entry that is gone, a baseline entry that appeared, and
a planted secret in a temporary tree that must fail the gate.

Every planted value here is assembled at run time, the same way
`tests/test_secret_precision.py` does it: this file must not carry a key-shaped literal of
its own, because the gate it tests would then have to name it in the baseline.
"""
import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import secrets  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "committed_secrets_gate", os.path.join(ROOT, "scripts", "committed_secrets.py"))
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)


def _token(prefix, body):
    """A provider-shaped value assembled here rather than written here."""
    return prefix + body


PASSWORD = _token("Xk9mQ2vL7", "pR4nT8wZ1aB")

# Assembled from two halves for the same reason: a PEM header written whole would be a hit
# this file then has to name in the baseline, and a fixture is not a thing to baseline.
PEM_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"

# The five cases the old gate let through: a case-sensitive grep that stopped at a
# quotation mark and read five extensions. Each entry is (file, text, the shape expected).
PLANTED = (
    ("settings.py", 'api_key = "%s"\n' % _token("9f8e7d6c5b4a3928", "1706f5e4d3c2b1a0"),
     "assignment:api_key"),
    ("auth.py", 'PASSWORD = "%s"\n' % _token("Xk9mQ2vL7", "pR4nT8wZ1aB"),
     "assignment:password"),
    ("deploy.sh", "GITHUB_TOKEN=%s\n" % _token("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
     "github_token"),
    ("key.txt", PEM_HEADER + "\n", "private_key"),
    ("notes.md", 'stripe = "%s"\n' % _token("sk_live_", "51H8xQ2abcdefghijklmnop"),
     "stripe_live"),
)



def _write(root, files):
    """Write a small tree and return its paths, in a stable order."""
    for rel, text in files.items():
        full = os.path.join(str(root), rel)
        parent = os.path.dirname(full)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(text)
    return sorted(files)


def _baseline(entries):
    return {"hits": [dict(entry, count=entry.get("count", 1)) for entry in entries]}


def _entry(root, hit, reason="a fixture"):
    """A baseline entry for one hit, with the precision layer's verdict on its own line."""
    said, _ = gate.verdict(str(root), hit)
    return {"path": hit["path"], "detector": gate.DETECTOR, "shape": hit["shape"],
            "fingerprint": hit["fingerprint"], "precision": said, "reason": reason}


# --------------------------------------------------------------------------
# The cases the old gate missed
# --------------------------------------------------------------------------
def test_each_case_the_old_gate_let_through_is_found():
    for name, text, expected in PLANTED:
        shapes = [hit["shape"] for hit in secrets.scan_text(text, path=name)]
        assert expected in shapes, "%s: %s not in %s" % (name, expected, shapes)


def test_a_quoted_assignment_is_a_value_not_a_name():
    """The old pattern required the value to follow `=` with no quote in between."""
    hit = next(h for h in secrets.scan_text(PLANTED[0][1], path="settings.py")
               if h["shape"] == "assignment:api_key")
    assert hit["entropy"] >= secrets.MIN_ASSIGNMENT_ENTROPY
    assert "9f8e" in hit["value_redacted"]


# --------------------------------------------------------------------------
# The break-glass control: a planted secret in a temporary tree must fail the gate
# --------------------------------------------------------------------------
def test_a_planted_secret_in_a_temporary_tree_fails_the_gate(tmp_path):
    paths = _write(tmp_path, {"app.py": 'PASSWORD = "%s"\n' % PASSWORD})
    result = gate.check(str(tmp_path), baseline={"hits": []}, paths=paths)
    assert result["ok"] is False, "a planted password passed the gate"
    assert len(result["new"]) == 1
    assert result["new"][0]["path"] == "app.py"
    assert result["new"][0]["line"] == 1
    assert result["new"][0]["shape"] == "assignment:password"


def test_the_same_tree_passes_once_the_baseline_names_it(tmp_path):
    paths = _write(tmp_path, {"app.py": 'PASSWORD = "%s"\n' % PASSWORD})
    measured, _ = gate.scan(str(tmp_path), paths)
    result = gate.check(str(tmp_path), baseline=_baseline([_entry(tmp_path, measured[0])]),
                        paths=paths)
    assert result["ok"] is True, gate.report(result)


def test_a_clean_tree_passes_and_says_what_it_scanned(tmp_path):
    paths = _write(tmp_path, {"app.py": "import os\nTOKEN = os.environ['TOKEN']\n"})
    result = gate.check(str(tmp_path), baseline={"hits": []}, paths=paths)
    assert result["ok"] is True
    assert result["population"] == {"tracked_files": 1, "scanned": 1, "skipped_binary": 0,
                                    "skipped_over_cap": 0, "skipped_unreadable": 0,
                                    "skipped": {"binary": [], "over_cap": [],
                                                "unreadable": []}}


def test_a_binary_file_is_counted_rather_than_read(tmp_path):
    with open(os.path.join(str(tmp_path), "blob.bin"), "wb") as handle:
        handle.write(b"\x00\x01" + PASSWORD.encode("utf-8"))
    result = gate.check(str(tmp_path), baseline={"hits": []}, paths=["blob.bin"])
    assert result["ok"] is True
    assert result["population"]["skipped_binary"] == 1
    assert result["population"]["scanned"] == 0


# --------------------------------------------------------------------------
# The rules the gate states
# --------------------------------------------------------------------------
def test_a_tracked_dotenv_fails_by_name_and_an_example_does_not(tmp_path):
    paths = _write(tmp_path, {".env": "TOKEN=whatever\n",
                              ".env.example": "TOKEN=\n"})
    result = gate.check(str(tmp_path), baseline={"hits": []}, paths=paths)
    assert result["env"] == [".env"], result["env"]
    assert result["ok"] is False


def test_a_baseline_entry_the_tree_no_longer_holds_is_reported(tmp_path):
    paths = _write(tmp_path, {"app.py": "print('hello')\n"})
    gone = {"path": "app.py", "detector": gate.DETECTOR, "shape": "assignment:token",
            "fingerprint": "0" * 16, "precision": "accept", "reason": "a fixture", "count": 1}
    result = gate.check(str(tmp_path), baseline=_baseline([gone]), paths=paths)
    assert result["ok"] is False
    assert result["stale"] == [gone]


def test_a_baseline_entry_without_a_reason_fails(tmp_path):
    paths = _write(tmp_path, {"app.py": 'PASSWORD = "%s"\n' % PASSWORD})
    measured, _ = gate.scan(str(tmp_path), paths)
    result = gate.check(str(tmp_path),
                        baseline=_baseline([_entry(tmp_path, measured[0], reason=" ")]),
                        paths=paths)
    assert result["ok"] is False
    assert result["unexplained"]


def test_a_second_copy_of_a_known_value_is_a_change_not_a_pass(tmp_path):
    """A baseline entry carries the number of copies it measured, so a new copy is a change."""
    paths = _write(tmp_path, {"key.py": 'a = "%s"; b = "%s"\n' % (PEM_HEADER, PEM_HEADER)})
    measured, _ = gate.scan(str(tmp_path), paths)
    assert len(measured) == 2, measured
    result = gate.check(str(tmp_path), baseline=_baseline([_entry(tmp_path, measured[0])]),
                        paths=paths)
    assert result["ok"] is False
    assert [entry["count"] for entry in result["changed"]] == [1]


def test_the_same_value_in_another_file_is_a_new_hit(tmp_path):
    """The path is part of what a hit is, so a copy in a second file is not the same hit."""
    line = 'PASSWORD = "%s"\n' % PASSWORD
    paths = _write(tmp_path, {"a.py": line, "b.py": line})
    measured, _ = gate.scan(str(tmp_path), paths)
    assert len(measured) == 2
    result = gate.check(str(tmp_path), baseline=_baseline([_entry(tmp_path, measured[0])]),
                        paths=paths)
    assert result["ok"] is False
    assert [hit["path"] for hit in result["new"]] == ["b.py"]


def test_the_gate_never_prints_the_raw_value(tmp_path):
    paths = _write(tmp_path, {"app.py": 'PASSWORD = "%s"\n' % PASSWORD})
    text = gate.report(gate.check(str(tmp_path), baseline={"hits": []}, paths=paths))
    assert PASSWORD not in text, "the gate printed the value it found"
    assert "Xk9m...aB" in text, "the report must name the value well enough to recognise it"
    assert "app.py:1" in text and "assignment:password" in text


def test_write_baseline_refuses_to_run_in_ci(tmp_path, monkeypatch):
    """A baseline written by the job it gates is a permission, not a measurement."""
    monkeypatch.setenv("CI", "true")
    with pytest.raises(SystemExit) as refused:
        gate.main(["--write-baseline", "--baseline", os.path.join(str(tmp_path), "b.json")])
    assert refused.value.code == 2


def test_the_workflow_calls_the_check_mode_and_never_the_writer():
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
        text = handle.read()
    assert "scripts/committed_secrets.py --check" in text
    assert "write-baseline" not in text


# --------------------------------------------------------------------------
# The fingerprint the baseline binds to
# --------------------------------------------------------------------------
def test_the_fingerprint_is_stable_short_and_not_the_value():
    one = secrets.fingerprint(PASSWORD)
    assert one == secrets.fingerprint(PASSWORD)
    assert one != secrets.fingerprint(PASSWORD + "x")
    assert len(one) == 16 and all(c in "0123456789abcdef" for c in one)
    assert PASSWORD not in one


def test_a_hit_carries_no_fingerprint_unless_asked():
    """The addition is opt-in: a caller that prints a hit is unchanged."""
    assert "fingerprint" not in secrets.scan_text('PASSWORD = "%s"\n' % PASSWORD)[0]
    assert "fingerprint" in secrets.scan_text('PASSWORD = "%s"\n' % PASSWORD,
                                              fingerprints=True)[0]


# --------------------------------------------------------------------------
# The committed baseline, against the tree it was measured on
# --------------------------------------------------------------------------
def test_the_committed_baseline_names_every_hit_in_this_tree():
    result = gate.check(ROOT)
    assert result["ok"] is True, gate.report(result)
    assert result["population"]["scanned"] > 1000, result["population"]


def test_every_baseline_entry_says_what_it_is():
    baseline = gate.load()
    assert baseline["measured_on"]["commit"], "the baseline has to name the commit it measured"
    for entry in baseline["hits"]:
        assert entry["reason"].strip(), "a hit with no reason: %r" % (entry,)
        assert len(entry["fingerprint"]) == 16
        assert entry["path"] and entry["shape"]
        assert int(entry["count"]) >= 1
        assert entry["precision"] in ("accept", "refuse")

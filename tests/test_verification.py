"""The verification record: the claim word, the two artefacts, and the refusals."""

import hashlib
import json
import os

import pytest

from engine import verification


def _authorization(diverged):
    probes = [
        {"probe": "owner", "status": 200, "body": "object 1 arsenal-marker"},
        {"probe": "other", "status": 200 if diverged else 404, "body": "object 1 arsenal-marker" if diverged else "not found"},
        {"probe": "anonymous", "status": 401, "body": "sign in"},
    ]
    result = {"state": "diverged" if diverged else "clean", "probes": probes}
    if diverged:
        result["findings"] = [{"probe": "other"}]
    return result


def test_a_divergence_is_observed_and_its_impact_is_not_claimed():
    record = verification.from_authorization(_authorization(True))
    assert record["claim"] == "observed"
    assert any("second account" in line for line in record["proven"])
    assert any("beyond reading it" in line for line in record["unproven"])
    assert record["acceptance_test"]
    assert len(record["evidence"]) == 3


def test_a_clean_run_is_observed_but_does_not_claim_the_endpoint_is_safe():
    record = verification.from_authorization(_authorization(False))
    assert record["claim"] == "observed"
    assert record["unproven"]


def test_an_unproven_run_says_unproven_rather_than_clean():
    record = verification.from_authorization({"state": "unproven", "reason": "owner saw 404", "probes": []})
    assert record["claim"] == "unproven"
    assert "owner saw 404" in record["statement"]


def test_a_judgement_cannot_be_recorded_as_an_observation():
    with pytest.raises(ValueError):
        verification.record("impact is severe", "certain")
    with pytest.raises(ValueError):
        verification.record("no evidence", "observed")


def test_redaction_masks_the_copy_and_leaves_the_raw_file_alone(tmp_path):
    raw = tmp_path / "raw.html"
    redacted = tmp_path / "redacted.html"
    raw.write_text(
        "owner alice@example.com phone +201234567890 card 4111111111111111 marker arsenal-0a1b2c3d4e5f",
        encoding="utf-8",
    )
    raw_before = hashlib.sha256(raw.read_bytes()).hexdigest()
    result = verification.redact_file(str(raw), str(redacted), keep=["arsenal-0a1b2c3d4e5f"])

    assert result["raw"]["sha256_at_verification"] == raw_before
    assert result["raw"]["leaves_sandbox"] is False
    assert result["redacted"]["leaves_sandbox"] is True
    assert result["redacted"]["sha256"] != result["raw"]["sha256_at_verification"]
    assert hashlib.sha256(raw.read_bytes()).hexdigest() == raw_before

    masked = redacted.read_text(encoding="utf-8")
    assert "alice@example.com" not in masked
    assert "4111111111111111" not in masked
    assert "arsenal-0a1b2c3d4e5f" in masked
    assert set(result["redacted"]["masked"]) >= {"email", "phone", "card"}


def test_the_raw_record_never_claims_the_file_was_preserved(tmp_path):
    """No hash of the raw exists from before redaction, so no verdict is reported.

    The only hash available is taken inside this function, at verification time,
    and it is named as that. A boolean named raw_preserved would have to answer
    true in the case nobody knows, which is the case that matters.
    """
    raw = tmp_path / "raw.txt"
    redacted = tmp_path / "redacted.txt"
    raw.write_text("owner alice@example.com", encoding="utf-8")

    result = verification.redact_file(str(raw), str(redacted))

    assert "raw_preserved" not in result
    assert "preserved" not in json.dumps(result)
    assert result["raw"]["sha256_at_verification"] == hashlib.sha256(raw.read_bytes()).hexdigest()


def test_a_raw_file_that_changes_during_redaction_is_not_called_preserved(tmp_path, monkeypatch):
    """The bytes the copy was made from and the bytes on disk at the end can differ.

    A comparison written inside this function cannot see that, because it compares
    the file with itself. Nothing here may report the raw as preserved.
    """
    raw = tmp_path / "raw.txt"
    redacted = tmp_path / "redacted.txt"
    raw.write_text("owner alice@example.com", encoding="utf-8")
    before = hashlib.sha256(raw.read_bytes()).hexdigest()

    real_mask = verification.mask

    def mask_and_rewrite(text, keep=None):
        raw.write_text("owner alice@example.com appended by another writer", encoding="utf-8")
        return real_mask(text, keep)

    monkeypatch.setattr(verification, "mask", mask_and_rewrite)
    result = verification.redact_file(str(raw), str(redacted))

    assert hashlib.sha256(raw.read_bytes()).hexdigest() != before
    assert "raw_preserved" not in result
    assert "preserved" not in json.dumps(result)


def test_a_deleted_raw_cannot_be_called_preserved(tmp_path):
    """Once the raw is gone there is nothing to compare, and no field says otherwise."""
    raw = tmp_path / "raw.txt"
    redacted = tmp_path / "redacted.txt"
    raw.write_text("owner alice@example.com", encoding="utf-8")

    result = verification.redact_file(str(raw), str(redacted))
    os.remove(raw)

    assert "raw_preserved" not in result
    assert "preserved" not in json.dumps(result)
    with pytest.raises(FileNotFoundError):
        verification.redact_file(str(raw), str(redacted))


def test_no_divergence_means_no_video(tmp_path):
    plan = verification.capture_plan(
        [{"action": "GET", "url": "https://x/1", "status": 404, "effect": "not found"}],
        "policy text with no recording clause",
        diverged=False,
    )
    assert plan["video"]["state"] == "not_recorded"
    assert plan["raw"]["leaves_sandbox"] is False
    assert plan["redacted"]["leaves_sandbox"] is True


def test_consent_comes_from_the_policy_and_silence_is_not_consent():
    assert verification.consent_from_policy("We welcome a video PoC")["state"] == verification.CONSENT_ALLOWED
    assert verification.consent_from_policy("Do not attach video or screenshots")["state"] == verification.CONSENT_FORBIDDEN
    silent = verification.consent_from_policy("Reports must include steps to reproduce.")
    assert silent["state"] == verification.CONSENT_OFFER
    assert silent["note"]

    plan = verification.capture_plan([], "Reports must include steps to reproduce.", diverged=True)
    assert plan["video"]["attached"] is False


def test_the_timeline_is_ordered_and_carries_the_effect_of_each_step():
    steps = [
        {"action": "GET", "url": "https://x/1", "status": 200, "effect": "owner sees object"},
        {"action": "GET", "url": "https://x/1", "status": 200, "effect": "second account sees the same object"},
    ]
    rows = verification.timeline(steps)
    assert [row["index"] for row in rows] == [1, 2]
    assert rows[1]["effect"].startswith("second account")


def test_the_rendered_block_names_the_claim_before_the_evidence():
    text = verification.render([verification.from_authorization(_authorization(True))])
    assert text.startswith("CLAIM (observed):")
    assert "unproven:" in text
    assert "sha256=" in text

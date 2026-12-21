"""The durable run record: what it keeps, and what it refuses to keep.

The rule these tests hold: a field the record cannot fill is null with a reason,
never zero and never missing; and a secret on a command line is removed while the
argument that decides scope stays. Each test fails if its check is removed.
"""

import pytest

from engine import history, redact

TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"


def _run(**kwargs):
    base = dict(program="acme", target="app.example.com", route="smart_scan",
                at="2026-12-21T12:00:00Z")
    base.update(kwargs)
    return history.make_run(**base)


def test_a_measured_duration_is_recorded_and_is_never_zero():
    run = _run(duration_ms=1234, started_at="2026-12-21T11:59:58Z",
               finished_at="2026-12-21T12:00:00Z")

    assert run["duration_ms"] == 1234
    assert run["started_at"] == "2026-12-21T11:59:58Z"
    assert run["finished_at"] == "2026-12-21T12:00:00Z"
    assert "duration_unknown_reason" not in run


def test_a_run_that_could_not_be_measured_says_so_rather_than_zero():
    run = _run(duration_ms=None, duration_unknown_reason="clock_unavailable")

    assert run["duration_ms"] is None
    assert run["duration_unknown_reason"] == "clock_unavailable"
    assert run["duration_ms"] != 0


def test_a_tool_that_did_not_report_a_duration_is_null_with_a_reason():
    run = _run(tools=[{"tool_id": "xss_reflected", "status": "ok"}])

    assert run["tools"][0]["duration_ms"] is None
    assert run["tools"][0]["duration_unknown_reason"] == "not_measured"


def test_argv_keeps_the_scope_relevant_arguments_and_drops_the_secret():
    run = _run(tools=[{
        "tool_id": "xss_reflected",
        "argv": ["--url", "https://app.example.com/search?q=test",
                 "--token=" + TOKEN, "--header", "Authorization: Bearer " + TOKEN],
    }])

    argv = run["tools"][0]["argv"]

    assert "--url" in argv
    assert "https://app.example.com/search?q=test" in argv
    assert not any(TOKEN in item for item in argv)
    assert "--token=<redacted>" in argv
    assert any(item.startswith("Authorization: Bearer <redacted>") for item in argv)
    assert run["tools"][0]["argv_redacted"] >= 2


def test_a_separate_flag_and_value_pair_keeps_the_flag_and_loses_the_value():
    outcome = redact.redact_argv(["--api-key", "s3cr3t-value", "--url", "https://x.example/a"])

    assert outcome["reason"] is None
    assert outcome["argv"] == ["--api-key", "<redacted>", "--url", "https://x.example/a"]


def test_credentials_in_a_url_are_removed_and_the_host_survives():
    outcome = redact.redact_argv(["https://user:pass@app.example.com/path?token=abc&q=1"])

    kept = outcome["argv"][0]
    assert kept.startswith("https://<redacted>@app.example.com/path")
    assert "pass" not in kept
    assert "token=abc" not in kept
    assert "q=1" in kept


def test_an_argument_that_cannot_be_redacted_safely_is_not_stored():
    run = _run(tools=[{
        "tool_id": "gql_assessor",
        "argv": ["--json", '{"query": "x", "token": "abc123"}'],
    }])

    entry = run["tools"][0]

    assert entry["argv"] is None
    assert entry["argv_not_recorded"] == redact.NOT_REDACTABLE
    assert "abc123" not in str(run)


def test_a_run_with_no_environment_leaves_the_environment_fields_null_with_a_reason():
    run = _run()

    environment = run["environment"]

    assert environment["applicable"] is False
    assert environment["reason"] == "tool_run_has_no_environment"
    assert environment["image_digest"] is None
    assert environment["backend"] is None
    assert environment["provider_version"] is None


def test_a_run_that_names_no_artefact_leaves_the_artefact_fields_null_with_a_reason():
    run = _run()

    assert run["artefact"]["applicable"] is False
    assert run["artefact"]["reason"] == "run_named_no_artefact"
    assert run["artefact"]["sha256"] is None
    assert run["artefact"]["authenticity"] is None


def test_an_environment_run_carries_the_digest_and_the_provider_versions():
    run = _run(route="environment",
               environment={"applicable": True, "image_digest": "sha256:" + "a" * 64,
                            "backend": "docker", "provider_version": "27.1.1"},
               artefact={"applicable": True, "sha256": "b" * 64,
                         "authenticity": "manifest_and_anchor"},
               manifest_sha256="c" * 64, job_id="job_123")

    assert run["environment"]["image_digest"] == "sha256:" + "a" * 64
    assert run["environment"]["backend"] == "docker"
    assert run["artefact"]["authenticity"] == "manifest_and_anchor"
    assert run["manifest_sha256"] == "c" * 64
    assert run["job_id"] == "job_123"


def test_a_run_that_was_not_given_a_job_id_is_its_own_job():
    run = _run()

    assert run["job_id"] == run["run_id"]
    assert run["manifest_sha256"] is None


def test_a_run_without_an_exit_code_names_the_termination_reason():
    run = _run(termination={"exit_code": None, "reason": "timed_out"})

    assert run["termination"]["exit_code"] is None
    assert run["termination"]["reason"] == "timed_out"


def test_the_record_survives_a_round_trip_through_the_store(tmp_path):
    from engine import access
    book = history.History(access.FileStateStore(str(tmp_path / "state.json")))
    kept = book.record(program="acme", target="app.example.com", route="smart_scan",
                       at="2026-12-21T12:00:00Z", duration_ms=42,
                       tools=[{"tool_id": "x", "argv": ["--token=" + TOKEN]}])

    stored = book.runs(limit=1)[0]

    assert stored["run_id"] == kept["run_id"]
    assert stored["duration_ms"] == 42
    assert TOKEN not in str(stored)

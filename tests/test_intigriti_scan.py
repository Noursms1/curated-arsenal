# -*- coding: utf-8 -*-
"""A scan under an Intigriti program: the platform, the header, and the refusal.

Four things this file exists for, each of them a defect the audit found:

  * a scan selected against an Intigriti program is verified by Intigriti and
    says so, and HackerOne is never asked about it;
  * the same handle on two platforms is refused rather than answered by
    whichever one the server happened to try;
  * a refusal names the platform that refused, not the other one;
  * the program's required identification header reaches the recon chain's own
    requests, not only the tool runs.

Plus the gate: a program that publishes a zero rate has forbidden automated
testing, and friendly prose must not talk it out of that.

Every test is hermetic. The platform clients and the recon chain's sources are
stubbed, so nothing here reaches a network.
"""
from __future__ import annotations

import pytest

from engine import hackerone_api, intigriti_api, recon
from app import history_book
from engine.sources import archive
from engine.sources import asn as asn_source
from engine.sources import ct, dns_intel, endpoints, http, states

PAT = "pat-0123456789abcdef"
INTIGRITI = {"X-Intigriti-Token": PAT, "X-Intigriti-Username": "nour"}
HACKERONE = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-token"}
HOST = "in-scope.intigriti.test"
PROGRAM_ID = "8f14e45f-ceea-467a-9a3a-1c0ffee12345"
POLICY = "Automated scanning of the in-scope assets is permitted."


@pytest.fixture(autouse=True)
def _attested(monkeypatch):
    """These tests are about the platform, the header and the scope, not the
    attestation. The gate is exercised where it lives - the module tests in
    tests/test_attestations.py and one route-level refusal there - so here it
    answers as a valid one would and the subject stays the subject."""
    from engine import attestations as attestation_model

    def valid(self, **kwargs):
        return {"status": attestation_model.VALID, "layer": attestation_model.PROGRAM,
                "reason": "attested", "sentence": "Attested.",
                "platform": {"version": "p", "made_at": "2026-12-26T00:00:00.000Z"},
                "program": {"version": "q", "made_at": "2026-12-26T00:00:00.000Z"}}

    monkeypatch.setattr(attestation_model.Attestations, "check", valid)


@pytest.fixture(autouse=True)
def _fresh_scope_cache():
    """A scope cache shared by every test would answer for another test's program."""
    intigriti_api.CACHE.clear()
    yield
    intigriti_api.CACHE.clear()


def program(
    *,
    rate: int | None = 5,
    request_header: str | None = "X-Bug-Bounty: <username>",
    description: str = POLICY,
):
    return intigriti_api.Program(
        program_id=PROGRAM_ID,
        handle="acme",
        name="Acme",
        domains=(
            intigriti_api.Domain(identifier=HOST, type_name="url"),
        ),
        rules=intigriti_api.RulesOfEngagement(
            version_id="rules-1",
            description=description,
            requirements=intigriti_api.TestingRequirements(
                automated_tooling=rate,
                request_header=request_header,
            ),
            safe_harbour=True,
        ),
        fetched_at="2026-12-19T10:00:00Z",
    )


def stub_intigriti(monkeypatch, record=None, calls=None):
    record = record or program()

    def fetch(program_id, pat, timeout=15):
        if calls is not None:
            calls.append((program_id, pat))
        return record

    monkeypatch.setattr(intigriti_api, "fetch_program", fetch)
    return record


def stub_hackerone(monkeypatch, calls=None):
    def fetch(program, username, token, **kwargs):
        if calls is not None:
            calls.append((program, username))
        raise AssertionError("HackerOne was asked about a program the caller named Intigriti")

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", fetch)


def stub_chain(monkeypatch, fetched=None):
    """The recon chain with every source stubbed, and every fetch recorded."""
    page = http.Answer(
        url="https://%s/" % HOST,
        state=states.ANSWERED,
        status=200,
        body="<html><a href='/api/v1/team'>t</a></html>",
        headers={"server": "nginx"},
        final_url="https://%s/" % HOST,
    )

    def fetch(url, **kwargs):
        if fetched is not None:
            fetched.append((url, dict(kwargs.get("headers") or {})))
        return page

    monkeypatch.setattr(ct, "discover", lambda *a, **k: {"hosts": [], "outcomes": [], "state": states.EMPTY})
    monkeypatch.setattr(dns_intel, "resolve", lambda *a, **k: {"hosts": [], "count": 0})
    monkeypatch.setattr(asn_source, "lookup", lambda *a, **k: {"records": [], "skipped_addresses": []})
    monkeypatch.setattr(http, "fetch", fetch)
    # The archive is the one provider that reaches the network without going
    # through engine.sources.http, so it is stubbed by name.
    monkeypatch.setattr(
        archive,
        "discover",
        lambda *a, **k: {"endpoints": [], "count": 0, "outcomes": [], "state": states.EMPTY},
    )
    monkeypatch.setattr(
        endpoints,
        "extract",
        lambda host, **kwargs: {
            "endpoints": [],
            "count": 0,
            "outcomes": [],
            "state": states.EMPTY,
            "sentence": "no endpoint",
            "page_url": "https://%s/" % HOST,
            "duration_ms": 0,
        },
    )
    # The routes run the chain in a child now, where none of the stubs above can
    # reach it. The child's start is intercepted and answers with the report a
    # stubbed chain would have produced - and the job it was handed is recorded,
    # because the job is where the run's required headers are decided now.
    import json as _json

    from engine import runner as runner_module

    inner = runner_module.run_tool

    def run_tool(script_path=None, args=None, **kwargs):
        if kwargs.get("module") == "engine.recon_child":
            try:
                job = _json.loads(kwargs.get("stdin_data") or "{}")
            except ValueError:
                job = {}
            headers = dict(job.get("headers") or {})
            if fetched is not None:
                fetched.append(("https://%s/" % (job.get("target") or HOST), headers))
            built = {
                "recon_version": "1",
                "target": job.get("target"),
                "host": job.get("target"),
                "apex": job.get("target"),
                "program": job.get("program"),
                "steps": {"subdomains": {"state": "empty", "partial": False, "count": 0,
                                         "hosts": [], "outcomes": [],
                                         "sentence": "No source answered."}},
                "identification": {"headers": sorted(headers),
                                   "source": "program" if headers else None},
                "findings": [], "context": [], "sources": [],
                "route_checks": {"state": "not_checked"},
            }
            return {"status": "ok", "exit_code": 0, "stdout": _json.dumps(built) + "\n",
                    "stderr": "", "duration_ms": 1, "connections": 0, "guard": []}
        return inner(script_path, args, **kwargs)

    monkeypatch.setattr(runner_module, "run_tool", run_tool)
    return fetched


def recon_body(**overrides):
    """A scan body for an Intigriti program, with the code-of-conduct answers.

    The answers travel because the gate asks for them: an Intigriti run with no
    attestation is refused before recon starts, which is the behaviour
    tests/test_intigriti_native.py asserts. These tests are about the scope, the
    header and the chain, so they answer the way a researcher would.
    """
    body = {
        "target": HOST,
        "program": "acme",
        "program_source": "intigriti",
        "program_id": PROGRAM_ID,
        "ai_use": {
            "directly_discovered": True,
            "tested_on_target": True,
            "understood": True,
            "ai_used": False,
            "ai_disclosure": "",
        },
    }
    body.update(overrides)
    return body


# ------------------------------------------------------------ the run record
DISCLOSURE = ("Two test accounts and a hand comparison of the responses; an assistant helped "
              "tighten the write-up and every step was re-run by hand.")


def _answers(**overrides):
    answers = {
        "directly_discovered": True,
        "tested_on_target": True,
        "understood": True,
        "ai_used": True,
        "ai_disclosure": DISCLOSURE,
    }
    answers.update(overrides)
    return answers


def _records(path):
    """Every run record written to the log, oldest first."""
    import json

    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_the_answers_the_gate_asked_for_reach_the_run_record(client, auth, monkeypatch, tmp_path):
    """The gate asking the questions and the record keeping the answers are two guarantees.

    The first was tested and the second was not: a regression that dropped the
    block from the record would have left every test green while the disclosure a
    report was written under went missing. This asserts the fields by value, not
    that a key exists - a key present with empty answers is the failure that
    matters.
    """
    log = tmp_path / "runs.jsonl"
    monkeypatch.setenv("ARSENAL_RUN_LOG", str(log))
    stub_intigriti(monkeypatch)
    stub_chain(monkeypatch)

    response = client.post(
        "/api/recon",
        json=recon_body(ai_use=_answers()),
        headers=dict(auth, **INTIGRITI),
    )
    assert response.status_code == 200, response.get_data(as_text=True)

    # A recon run is kept in the run history, not in the audit line, so the
    # history entry is what has to carry the answers.
    payload = response.get_json()
    run_id = payload.get("run_id") or (payload.get("result") or {}).get("run_id")
    assert run_id, "the response named no run id: %s" % sorted(payload)
    entry = history_book().run(run_id)
    assert entry is not None, "the run was not kept"
    block = (entry.get("conduct") or {}).get("intigriti")
    assert block, "the kept run carried no code-of-conduct answers"
    assert block["status"] == "allowed"
    assert block["answers"]["directly_discovered"] is True
    assert block["answers"]["tested_on_target"] is True
    assert block["answers"]["understood"] is True
    assert block["answers"]["ai_used"] is True
    assert block["answers"]["ai_disclosure"] == DISCLOSURE
    assert block["disclosure"] == DISCLOSURE
    assert block["source"].startswith("https://kb.intigriti.com")
    assert block["quotes"], "the record kept the answers but not the rules they were given under"
    # And the run it belongs to is a real record, not a stub written by the test.
    assert entry["program"] == "acme"
    assert entry["run_id"] == run_id


@pytest.mark.parametrize("attestation", [None, _answers(understood=False), _answers(ai_disclosure="")])
def test_a_run_the_gate_refused_writes_no_record(client, auth, monkeypatch, tmp_path, attestation):
    """The other direction: nothing was run, so there is nothing to record.

    A refusal that still wrote a record would let a report claim a run under an
    attestation the gate never accepted - the record would outlive the refusal.
    """
    log = tmp_path / "runs.jsonl"
    monkeypatch.setenv("ARSENAL_RUN_LOG", str(log))
    stub_intigriti(monkeypatch)
    stub_chain(monkeypatch)
    monkeypatch.setattr(
        recon, "run", lambda *a, **k: pytest.fail("a run the gate refused must not start"))

    body = recon_body()
    if attestation is None:
        body.pop("ai_use", None)
    else:
        body["ai_use"] = attestation

    response = client.post("/api/recon", json=body, headers=dict(auth, **INTIGRITI))
    assert response.status_code == 403, response.get_data(as_text=True)
    assert _records(log) == [], "a refused run wrote a record"


# --------------------------------------------------------------- the platform
def test_a_scan_under_an_intigriti_program_is_verified_by_intigriti(
    client, auth, monkeypatch
):
    stub_intigriti(monkeypatch)
    h1_calls = []
    stub_hackerone(monkeypatch, h1_calls)
    stub_chain(monkeypatch)

    response = client.post(
        "/api/recon",
        json=recon_body(),
        headers=dict(auth, **INTIGRITI, **HACKERONE),
    )

    assert response.status_code == 200, response.get_data(as_text=True)
    authorization = response.get_json()["authorization"]
    assert authorization["verification"] == "verified_intigriti"
    assert authorization["source"] == "intigriti_api"
    assert authorization["verified_against"] == "api.intigriti.com"
    assert authorization["scope_entry"] == HOST
    assert authorization["program"] == "acme"
    assert h1_calls == []


def test_the_scope_comes_from_intigriti_and_not_from_a_stored_engagement(
    client, auth, monkeypatch, engagements_dir
):
    """A stored HackerOne engagement for the handle must not answer for Intigriti."""
    import json
    import os

    from conftest import engagement_record

    record = engagement_record(program="acme")
    with open(os.path.join(engagements_dir, "acme.json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle)

    stub_intigriti(monkeypatch)
    stub_hackerone(monkeypatch, [])
    stub_chain(monkeypatch)

    response = client.post("/api/recon", json=recon_body(), headers=dict(auth, **INTIGRITI))

    assert response.status_code == 200, response.get_data(as_text=True)
    authorization = response.get_json()["authorization"]
    assert authorization["verification"] == "verified_intigriti"
    assert authorization["source"] == "intigriti_api"


# --------------------------------------------------------------- the refusal
def test_a_refused_intigriti_token_names_intigriti(client, auth, monkeypatch):
    def refuse(program_id, pat, timeout=15):
        raise intigriti_api.IntigritiCredentialsRejected(intigriti_api.REJECTED_MESSAGE)

    monkeypatch.setattr(intigriti_api, "fetch_program", refuse)
    stub_chain(monkeypatch)

    response = client.post("/api/recon", json=recon_body(), headers=dict(auth, **INTIGRITI))

    assert response.status_code == 502
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "intigriti_credentials_rejected"
    assert "Intigriti" in payload["error"]["message"]
    assert "HackerOne" not in payload["error"]["message"]
    assert PAT not in response.get_data(as_text=True)


def test_an_unnamed_source_with_two_credentials_is_refused(client, auth, monkeypatch):
    """The same handle can live on both platforms: the server does not pick one."""
    intigriti_calls = []
    h1_calls = []
    stub_intigriti(monkeypatch, calls=intigriti_calls)
    stub_hackerone(monkeypatch, h1_calls)
    stub_chain(monkeypatch)

    body = recon_body()
    body.pop("program_source")
    response = client.post(
        "/api/recon", json=body, headers=dict(auth, **INTIGRITI, **HACKERONE)
    )

    assert response.status_code == 400
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "program_source_required"
    assert "program_source" in payload["error"]["message"]
    assert intigriti_calls == []
    assert h1_calls == []


def test_a_named_hackerone_program_never_asks_intigriti(client, auth, monkeypatch, policy_read_named_nothing):
    intigriti_calls = []
    stub_intigriti(monkeypatch, calls=intigriti_calls)
    stub_chain(monkeypatch)

    from engine.hackerone_api import ProgramScope
    from engine.scope import Asset

    def fetch(program, username, token, **kwargs):
        return ProgramScope(
            program=program,
            assets=[Asset("exact", HOST)],
            fetched_at="2026-12-19T10:00:00Z",
            policy=POLICY,
        )

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", fetch)

    body = recon_body(program_source="hackerone")
    body.pop("program_id")
    response = client.post("/api/recon", json=body, headers=dict(auth, **INTIGRITI, **HACKERONE))

    assert response.status_code == 200, response.get_data(as_text=True)
    authorization = response.get_json()["authorization"]
    assert authorization["verification"] == "verified_hackerone"
    assert authorization["source"] == "hackerone_api"
    assert authorization["verified_against"] == "api.hackerone.com"
    assert intigriti_calls == []


# --------------------------------------------------------------- the header
def test_the_recon_chain_sends_the_required_header(client, auth, monkeypatch):
    stub_intigriti(monkeypatch)
    fetched = stub_chain(monkeypatch, fetched=[])

    response = client.post("/api/recon", json=recon_body(), headers=dict(auth, **INTIGRITI))

    assert response.status_code == 200, response.get_data(as_text=True)
    report = response.get_json()["result"]
    assert report["identification"] == {"headers": ["X-Bug-Bounty"], "source": "program"}
    page_calls = [headers for url, headers in fetched if url.startswith("https://%s/" % HOST)]
    assert page_calls, "the chain never asked the target for its page"
    assert page_calls[0].get("X-Bug-Bounty") == "nour"


def test_a_header_that_cannot_be_formed_refuses_the_run(client, auth, monkeypatch):
    """A bare header name with no Intigriti username has no value to send."""
    stub_intigriti(monkeypatch)
    stub_chain(monkeypatch)

    headers = dict(auth, **{"X-Intigriti-Token": PAT})
    response = client.post("/api/recon", json=recon_body(), headers=headers)

    assert response.status_code == 403
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "program_header_unreadable"


# --------------------------------------------------------------- the gate
def test_a_zero_rate_refuses_even_when_the_prose_is_friendly(client, auth, monkeypatch):
    stub_intigriti(monkeypatch, program(rate=0, description=POLICY))
    stub_chain(monkeypatch)

    response = client.post("/api/recon", json=recon_body(), headers=dict(auth, **INTIGRITI))

    assert response.status_code == 403
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "program_rule_forbidden"

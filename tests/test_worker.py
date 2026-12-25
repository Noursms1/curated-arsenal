# -*- coding: utf-8 -*-
"""The worker channel, the queue, and the switch that turns the tools back on.

What is proved here, without a container: the channel refuses an unsigned, stale,
tampered or replayed request; the queue moves a job through queued -> claimed ->
done and recovers one whose worker died holding it; the app's worker routes carry
a job end to end against a tool that refuses for its own reason (no daemon here),
which is enough to prove the pipe and not enough to prove the engine; and the
container tools come off the unavailable marker only when a worker has actually
answered, and go back on when it stops.

The container itself is proved in `tests/test_worker_container.py`, which needs a
daemon and runs the real image through this same pipe.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import availability, execution_mode as em, job_queue, worker_protocol  # noqa: E402

import app as app_module  # noqa: E402

SECRET = "0123456789abcdef0123456789abcdef"


@pytest.fixture(autouse=True)
def channel(monkeypatch, tmp_path):
    monkeypatch.setenv(worker_protocol.SECRET_ENV, SECRET)
    monkeypatch.setenv("ARSENAL_QUEUE_DIR", str(tmp_path / "queue"))
    monkeypatch.setenv("ARSENAL_EXECUTION_WORKER", "on")
    # The mode is configuration now. These tests are about the worker channel, so
    # the deployment is set to `worker` here rather than inferred from a host that
    # happens to have no docker - which is what made them pass locally and fail on
    # a runner that has one.
    monkeypatch.setenv("EXECUTION_MODE", "worker")
    app_module._QUEUE.clear()
    availability.refresh()
    yield
    app_module._QUEUE.clear()
    availability.refresh()


def _signed(method, path, body=b"", worker_id="worker-test"):
    return worker_protocol.headers(method, path, body, worker_id=worker_id, key=SECRET)


# ------------------------------------------------------------------ the channel
def test_a_signed_request_is_accepted():
    body = b'{"a":1}'
    accepted, info = worker_protocol.verify("POST", "/api/worker/claim",
                                            _signed("POST", "/api/worker/claim", body), body)
    assert accepted is True, info
    assert info["worker_id"] == "worker-test"


def test_an_unsigned_request_is_refused():
    accepted, info = worker_protocol.verify("POST", "/api/worker/claim", {}, b"{}")
    assert accepted is False
    assert info["reason"] == "unsigned"


def test_a_tampered_body_is_refused():
    headers = _signed("POST", "/api/worker/complete", b'{"job_id":"a"}')
    accepted, info = worker_protocol.verify("POST", "/api/worker/complete", headers,
                                            b'{"job_id":"b"}')
    assert accepted is False
    assert info["reason"] == "bad_signature"


def test_a_signature_for_one_route_does_not_work_on_another():
    headers = _signed("POST", "/api/worker/claim", b"{}")
    accepted, _info = worker_protocol.verify("POST", "/api/worker/complete", headers, b"{}")
    assert accepted is False


def test_a_stale_request_is_refused():
    stamp = "1000000"
    nonce = "n1"
    headers = {
        worker_protocol.TIMESTAMP_HEADER: stamp,
        worker_protocol.NONCE_HEADER: nonce,
        worker_protocol.SIGNATURE_HEADER: worker_protocol.sign(
            "POST", "/api/worker/claim", stamp, nonce, b"{}", key=SECRET),
    }
    accepted, info = worker_protocol.verify("POST", "/api/worker/claim", headers, b"{}")
    assert accepted is False
    assert info["reason"] == "stale"


def test_a_replayed_request_is_refused_by_the_nonce_store(tmp_path):
    queue = job_queue.FileQueue(str(tmp_path / "q"))
    headers = _signed("POST", "/api/worker/claim", b"{}")
    first, _ = worker_protocol.verify("POST", "/api/worker/claim", headers, b"{}",
                                      seen_nonce=queue.seen_nonce)
    second, info = worker_protocol.verify("POST", "/api/worker/claim", headers, b"{}",
                                          seen_nonce=queue.seen_nonce)
    assert first is True
    assert second is False
    assert info["reason"] == "replayed"


def test_without_a_secret_the_channel_does_not_exist(monkeypatch):
    monkeypatch.delenv(worker_protocol.SECRET_ENV, raising=False)
    accepted, info = worker_protocol.verify("POST", "/api/worker/claim", {}, b"{}")
    assert accepted is False
    assert info["reason"] == "not_configured"


# -------------------------------------------------------------------- the queue
def test_a_job_moves_from_queued_to_claimed_to_done(tmp_path):
    queue = job_queue.FileQueue(str(tmp_path / "q"), lease_seconds=60)
    job = queue.enqueue({"tool_id": "security_lab", "argv": ["--reader", "strings"]})
    assert queue.get(job["job_id"])["state"] == job_queue.QUEUED
    claimed = queue.claim("worker-a")
    assert claimed["job_id"] == job["job_id"]
    assert claimed["state"] == job_queue.CLAIMED
    assert queue.claim("worker-b") is None, "a claimed job was handed out twice"
    done = queue.complete(job["job_id"], {"status": "completed"}, image_id="sha256:abc")
    assert done["state"] == job_queue.DONE
    assert done["image_id"] == "sha256:abc"


def test_a_job_whose_worker_died_is_claimable_again(tmp_path):
    queue = job_queue.FileQueue(str(tmp_path / "q"), lease_seconds=0)
    job = queue.enqueue({"tool_id": "security_lab"})
    assert queue.claim("worker-a")["job_id"] == job["job_id"]
    again = queue.claim("worker-b")
    assert again is not None, "an expired lease did not release the job"
    assert again["worker_id"] == "worker-b"
    assert again["attempts"] == 2


def test_a_failed_job_says_why(tmp_path):
    queue = job_queue.FileQueue(str(tmp_path / "q"))
    job = queue.enqueue({"tool_id": "security_lab"})
    queue.claim("worker-a")
    failed = queue.fail(job["job_id"], "worker_error", "the daemon was not there")
    assert failed["state"] == job_queue.FAILED
    assert failed["failure"]["detail"] == "the daemon was not there"


def test_the_package_is_stored_beside_the_job_and_hashed_by_the_caller(tmp_path):
    queue = job_queue.FileQueue(str(tmp_path / "q"))
    job = queue.enqueue({"tool_id": "security_lab"})
    source = tmp_path / "p.apk"
    source.write_bytes(b"PK\x03\x04payload")
    queue.store_package_from_path(job["job_id"], str(source))
    stored = queue.package_path(job["job_id"])
    assert stored and open(stored, "rb").read() == b"PK\x03\x04payload"


# ----------------------------------------------------------------- the routes
def test_the_worker_route_refuses_an_unsigned_caller(client):
    response = client.post("/api/worker/claim", data=b"{}")
    assert response.status_code == 401
    assert response.get_json()["error"]["detail"]["reason"] == "unsigned"


def test_a_claim_with_no_work_answers_204(client):
    response = client.post("/api/worker/claim", data=b"{}",
                           headers=_signed("POST", "/api/worker/claim", b"{}"))
    assert response.status_code == 204


def test_the_container_tools_are_unavailable_until_a_worker_answers(client, auth):
    availability.refresh()
    assert availability.available("security_lab") is False

    response = client.post("/api/worker/heartbeat",
                           data=json.dumps({"worker_id": "w1"}).encode(),
                           headers=_signed("POST", "/api/worker/heartbeat",
                                           json.dumps({"worker_id": "w1"}).encode(),
                                           worker_id="w1"))
    assert response.status_code == 200
    availability.refresh()
    assert availability.available("security_lab") is True
    assert availability.probe("security_lab")["resolved"] == "worker"


def test_a_stale_heartbeat_turns_the_tools_back_off(client):
    queue = app_module._queue()
    queue.heartbeat("w1")
    availability.refresh()
    assert availability.available("security_lab") is True
    # Age the heartbeat past the window the way a dead worker would.
    state = queue.worker_state()
    path = os.path.join(queue.root, "worker.json")
    payload = json.load(open(path))
    payload["at"] = payload["at"] - (job_queue.HEARTBEAT_TTL_SECONDS + 10)
    json.dump(payload, open(path, "w"))
    availability.refresh()
    assert availability.available("security_lab") is False


def test_the_switch_off_means_no_worker_even_with_a_heartbeat(client, monkeypatch):
    app_module._queue().heartbeat("w1")
    monkeypatch.setenv("ARSENAL_EXECUTION_WORKER", "off")
    availability.refresh()
    assert availability.available("security_lab") is False


# ---------------------------------------------------- the job a caller may read
def _enqueue(owner):
    """A job in the queue, owned by whoever the caller says."""
    queue = app_module._queue()
    return queue.enqueue({"tool_id": "security_lab_deep", "argv": ["--reader", "dex_surface"],
                          "package_sha256": None, "package_size": None, "program": None,
                          "owner": owner, "timeout": 900})


def test_a_job_belongs_to_the_caller_who_enqueued_it(client, auth, monkeypatch):
    # The deployment's mode is `worker` from the fixture, so the enqueue path is
    # the one under test here whatever this machine has installed.
    """The enqueue path records the owner the read compares, not a field nobody sets.

    Until 25 Dec the route that reads a job had no ownership check at all, and the job
    it read carried `caller` from a field the app never wrote - so the record said
    nothing and the read asked nothing. This pins the first half: the owner is written.

    The host is forced, not inherited: the enqueue path is taken only where there is no
    docker binary and a worker has answered, so on a machine with docker installed the
    same code runs inline and this test would be measuring the machine. It passed on a
    box without docker and failed on CI for exactly that reason.
    """
    monkeypatch.setattr(app_module, "_program_policy",
                        lambda scope, allow_attested=False, handle=None, tool_class=None:
                        {"status": "allowed", "decided_by": "rules", "profile": handle})
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)
    # The marker needs a worker that has answered, not only the switch: a heartbeat is
    # what makes the container tool available to enqueue.
    app_module._queue().heartbeat("worker-test", {})
    availability.refresh()
    response = client.post("/api/run_tool/security_lab_deep",
                           data={"args": json.dumps(["--reader", "dex_surface", "--apk",
                                                     app_module.PACKAGE_FIELD]),
                                 "program": "test-program",
                                 "file": (io.BytesIO(b"PK\x03\x04planted"), "p.apk")},
                           headers=auth, content_type="multipart/form-data")
    assert response.status_code == 202, response.get_data(as_text=True)
    job_id = response.get_json()["result"]["job_id"]
    job = app_module._queue().get(job_id)
    assert job["owner"] == {"label": "test-caller", "id": job["owner"]["id"]}, job
    assert job["owner"]["id"], "the owner carries no caller id, so nothing can be compared"


def _my_caller_id(client, auth, monkeypatch):
    # The deployment's mode is `worker` from the fixture, so the enqueue path is
    # the one under test here whatever this machine has installed.
    """The caller id the app resolves this key to, taken from a real enqueue.

    Forced to the enqueue path the same way the tests above are, so the id comes from a
    job whatever this host has installed.
    """
    monkeypatch.setattr(app_module, "_program_policy",
                        lambda scope, allow_attested=False, handle=None, tool_class=None:
                        {"status": "allowed", "decided_by": "rules", "profile": handle})
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)
    app_module._queue().heartbeat("worker-test", {})
    availability.refresh()
    response = client.post("/api/run_tool/security_lab_deep",
                           data={"args": json.dumps(["--reader", "dex_surface", "--apk",
                                                     app_module.PACKAGE_FIELD]),
                                 "program": "test-program",
                                 "file": (io.BytesIO(b"PK\x03\x04planted"), "p.apk")},
                           headers=auth, content_type="multipart/form-data")
    assert response.status_code == 202, response.get_data(as_text=True)
    job = app_module._queue().get(response.get_json()["result"]["job_id"])
    return job["owner"]["id"]


def test_a_missing_job_and_another_callers_job_answer_identically(client, auth, monkeypatch):
    """The refusal must not be an oracle, so the two answers are compared, not checked.

    Two tests that each pass say nothing about whether the answers differ: only the
    comparison does. A job that does not exist and a job that exists and belongs to
    somebody else have to be the same status, the same headers and the same body,
    byte for byte. Timing is outside what this can guarantee - a store lookup that
    misses and one that hits cost what they cost - so what is held here is the
    answer and the work behind it, not the nanosecond.
    """
    theirs = _enqueue({"id": "key-another", "label": "another-caller"})
    # The comparison has to run in both cases: a job that does not exist is compared
    # against nothing rather than answered early, so the two responses take the same
    # path. This counts the calls, because "the same answer" on its own does not say
    # the same work happened.
    calls = []
    real = app_module._job_is_the_callers

    def counting(job, call):
        calls.append(job)
        return real(job, call)

    monkeypatch.setattr(app_module, "_job_is_the_callers", counting)
    missing = client.get("/api/jobs/does-not-exist-at-all", headers=auth)
    other = client.get("/api/jobs/%s" % theirs["job_id"], headers=auth)
    assert len(calls) == 2, "the missing job was answered without comparing an owner"
    assert calls[0] is None and calls[1] is not None
    assert missing.status_code == other.status_code == 404
    assert dict(missing.headers) == dict(other.headers), (
        "the two answers carry different headers, which is a channel of its own")

    # The envelope carries the request's own identity - a scan id and three timestamps -
    # which differ for any two requests and say nothing about the job. Everything else
    # has to match exactly, so the comparison is on the answer rather than on the clock.
    def answer(response):
        body = dict(response.get_json())
        for field in ("scan_id", "started_at", "finished_at", "duration_ms"):
            body.pop(field, None)
        return body

    assert answer(missing) == answer(other), (
        "the two refusals differ, so comparing them tells a caller the job exists: %r vs %r"
        % (answer(missing), answer(other)))
    assert "document" not in json.dumps(other.get_json())


def test_a_job_with_no_recorded_owner_is_closed_to_every_caller(client, auth):
    """A job from before owners were recorded is not readable by accident."""
    job = _enqueue(None)
    response = client.get("/api/jobs/%s" % job["job_id"], headers=auth)
    assert response.status_code == 404, response.get_data(as_text=True)


def test_the_branch_a_run_takes_is_named_both_ways(client, auth, monkeypatch):
    """Enqueued where a worker can run it, inline where a daemon can: both answers named.

    `execution_mode` reads the host - a docker binary, a fresh worker heartbeat - so the
    same request takes a different path depending on where it lands. Forcing each side
    and asserting the answer is what keeps the other branch from going quietly
    unreachable: a change that made every deployment inline, or every one enqueued,
    fails here rather than on whichever machine happens to be missing docker.
    """
    monkeypatch.setattr(app_module, "_program_policy",
                        lambda scope, allow_attested=False, handle=None, tool_class=None:
                        {"status": "allowed", "decided_by": "rules", "profile": handle})
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)
    def post():
        # A fresh body per request: the multipart reader closes the stream it is given.
        return client.post("/api/run_tool/security_lab_deep", headers=auth,
                           content_type="multipart/form-data",
                           data={"args": json.dumps(["--reader", "dex_surface", "--apk",
                                                     app_module.PACKAGE_FIELD]),
                                 "program": "test-program",
                                 "file": (io.BytesIO(b"PK\x03\x04planted"), "p.apk")})

    # The deployment is a worker deployment (the fixture says so) and a worker has
    # answered: the run is handed over, and the answer says which mode took it.
    app_module._queue().heartbeat("worker-test", {})
    availability.refresh()
    assert availability.probe("security_lab_deep")["resolved"] == "worker"
    queued = post()
    assert queued.status_code == 202, queued.get_data(as_text=True)
    result = queued.get_json()["result"]
    assert result["job_id"]
    assert result["execution_mode"] == "worker"
    assert result["routing"]["required"] == "worker"
    assert result["routing"]["resolved"] == "worker"
    assert result["routing"]["executed"]["mode"] == "worker"
    assert result["routing"]["instance_identity"]["instance"]

    # The deployment is set to `local` and this host passes every grade: the run
    # happens here, and the document says so rather than leaving a reader to infer
    # the route from the absence of a job id.
    monkeypatch.setenv("EXECUTION_MODE", "local")
    monkeypatch.setattr(em, "_which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(em, "_run", lambda argv, timeout=None: {
        "ok": True, "detail": "sha256:abc", "stdout": "sha256:abc\n", "code": 0})
    availability.refresh()
    assert availability.probe("security_lab_deep")["resolved"] == "local"
    inline = post()
    body = inline.get_json()
    result = body.get("result") or {}
    assert inline.status_code != 202, inline.get_data(as_text=True)
    assert "job_id" not in result
    assert result.get("run_id"), body
    assert result["execution_mode"] == "local", (
        "the document does not say which mode ran it, so the route has to be inferred")
    assert result["routing"]["resolved"] == "local"
    assert result["routing"]["reason"] == "local_ready"
    assert result["routing"]["executed"]["mode"] == "local"


def test_ownership_is_the_caller_id_not_the_label(client, auth, monkeypatch):
    """A rotated key or a renamed label must not lock a caller out of their own job."""
    queue = app_module._queue()
    mine = _enqueue({"id": _my_caller_id(client, auth, monkeypatch),
                     "label": "a-label-that-changed"})
    queue.complete(mine["job_id"], {"status": "completed"}, image_id=None)
    response = client.get("/api/jobs/%s" % mine["job_id"], headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)


def test_the_worker_routes_are_closed_when_no_secret_is_configured(client, auth, monkeypatch):
    """A configuration defect shows before anyone calls a worker route."""
    monkeypatch.delenv(worker_protocol.SECRET_ENV, raising=False)
    health = client.get("/api/health").get_json()["result"]["worker_channel"]
    assert health["configured"] is False and health["routes"] == "closed", health
    assert "503" in health["says"]
    response = client.post("/api/worker/claim", data=b"{}")
    assert response.status_code == 503, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "not_configured"


def test_your_own_job_reads_back(client, auth, monkeypatch):
    """The mirror case: a fix that refused everyone would pass the test above."""
    job = _enqueue({"id": _my_caller_id(client, auth, monkeypatch), "label": "test-caller"})
    queue = app_module._queue()
    queue.complete(job["job_id"], {"status": "completed", "findings": []},
                   image_id="curated-arsenal/security-lab-deep:1")
    response = client.get("/api/jobs/%s" % job["job_id"], headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["result"]["document"]["status"] == "completed"

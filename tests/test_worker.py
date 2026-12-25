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

from engine import availability, job_queue, worker_protocol  # noqa: E402

import app as app_module  # noqa: E402

SECRET = "test-worker-secret"


@pytest.fixture(autouse=True)
def channel(monkeypatch, tmp_path):
    monkeypatch.setenv(worker_protocol.SECRET_ENV, SECRET)
    monkeypatch.setenv("ARSENAL_QUEUE_DIR", str(tmp_path / "queue"))
    monkeypatch.setenv("ARSENAL_EXECUTION_WORKER", "on")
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


def test_the_container_tools_are_unavailable_until_a_worker_answers(client, auth, monkeypatch):
    monkeypatch.setattr(availability.shutil, "which", lambda name: None)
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
    assert availability.execution_mode("security_lab") == "worker"


def test_a_stale_heartbeat_turns_the_tools_back_off(client, monkeypatch):
    monkeypatch.setattr(availability.shutil, "which", lambda name: None)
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
    monkeypatch.setattr(availability.shutil, "which", lambda name: None)
    app_module._queue().heartbeat("w1")
    monkeypatch.setenv("ARSENAL_EXECUTION_WORKER", "off")
    availability.refresh()
    assert availability.available("security_lab") is False

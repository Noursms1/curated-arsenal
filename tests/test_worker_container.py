# -*- coding: utf-8 -*-
"""A real job through the worker: app enqueues, worker claims, container runs, record lands.

This is the end-to-end proof the decision asks for, and it is deliberately the
whole path rather than a piece of it:

  1. the app is started on a real port with the deployment set to `worker` mode and
     the worker switch on, so it takes the enqueue route;
  2. a package goes in through the product route - upload, gates, class filter -
     and comes back 202 with a job id, because the app cannot run it;
  3. the worker, in this process, signs a claim over HTTP, fetches the package,
     checks its sha256 against the hash the job carries, and runs the tool;
  4. the tool runs its readers inside the real image, which is built here;
  5. the worker posts the document back, and the caller's poll of /api/jobs/<id>
     shows the document with the image id.

It needs a Docker daemon, so it cannot run where the app itself runs - which is
the point of the whole change. It costs one image build (~2 minutes) and is worth
it: a worker that has never run a job is the same class of thing as a test that
has never failed.

Run it with:  python -m pytest -q tests/test_worker_container.py
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest
import werkzeug.serving

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from conftest import PROGRAM, TEST_KEY  # noqa: E402
from engine import availability, job_queue, worker_protocol  # noqa: E402

import app as app_module  # noqa: E402
from worker import worker as worker_module  # noqa: E402

IMAGE = "curated-arsenal/security-lab-deep:1"
IMAGE_DIR = os.path.join(ROOT, "docker", "security-lab-deep")
PLANTED = os.path.join(ROOT, "tests", "fixtures", "apk_surface", "planted.apk")
SECRET = "worker-e2e-secret-0123456789abcdef"


@pytest.fixture(scope="module")
def built_image():
    if shutil.which("docker") is None:
        pytest.fail("no docker client: the worker's job cannot be run here, and a skip "
                    "would read as a pass")
    built = subprocess.run(["docker", "build", "--tag", IMAGE, IMAGE_DIR],
                           capture_output=True, text=True, timeout=1800)
    assert built.returncode == 0, built.stderr[-3000:]
    # The tool's child process gets a scrubbed environment (engine/runner.py copies a
    # fixed set of names), so an image tag in the parent's env never reaches it. The
    # image is built under the name the tool defaults to, which is also what a
    # deployment does.
    return IMAGE


@pytest.fixture
def deployment(monkeypatch, tmp_path, built_image):
    """The app as Vercel would run it: worker switch on, no daemon of its own."""
    queue_dir = tmp_path / "queue"
    monkeypatch.setenv(worker_protocol.SECRET_ENV, SECRET)
    monkeypatch.setenv("ARSENAL_QUEUE_DIR", str(queue_dir))
    monkeypatch.setenv("ARSENAL_EXECUTION_WORKER", "on")
    monkeypatch.setenv("ARSENAL_SECURITY_LAB_DEEP_IMAGE", built_image)
    # The deployment says `worker`, which is the fact that decides the route now.
    # The app no longer asks the host whether it could run the job itself, so this
    # test states the mode instead of hiding the daemon from a probe: a mode read
    # off the machine is what made the same commit pass here and fail on CI.
    monkeypatch.setenv("EXECUTION_MODE", "worker")
    monkeypatch.setattr(app_module, "_program_policy",
                        lambda scope, allow_attested=False, handle=None, tool_class=None:
                        {"status": "allowed", "decided_by": "rules", "profile": handle})
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)
    app_module._QUEUE.clear()
    availability.refresh()

    server = werkzeug.serving.make_server("127.0.0.1", 0, app_module.app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = "http://127.0.0.1:%d" % server.server_port
    try:
        yield {"url": url, "queue": queue_dir, "image": built_image}
    finally:
        server.shutdown()
        thread.join(timeout=5)
        app_module._QUEUE.clear()
        availability.refresh()


def _post_run(client, auth):
    with open(PLANTED, "rb") as handle:
        blob = handle.read()
    body = {
        "args": json.dumps(["--reader", "dex_surface", "--apk", app_module.PACKAGE_FIELD, "--json"]),
        "program": PROGRAM,
    }
    body["file"] = (io.BytesIO(blob), "package.apk")
    response = client.post("/api/run_tool/security_lab_deep", data=body, headers=auth,
                           content_type="multipart/form-data")
    return response, hashlib.sha256(blob).hexdigest()


def test_a_real_job_runs_through_the_worker_end_to_end(deployment, client, auth):
    worker = worker_module.Worker(deployment["url"], "worker-e2e",
                                  secret=SECRET,
                                  egress_log=os.path.join(str(deployment["queue"]), "egress.log"))
    # The worker answers first: an app with no daemon offers the container tools
    # only while a worker is alive, which is the switch.
    assert worker.heartbeat({"host": "e2e"})[0] == 200
    availability.refresh()
    assert availability.available("security_lab_deep") is True
    assert availability.probe("security_lab_deep")["resolved"] == "worker"

    # 1. the app cannot run it and says where it went
    response, package_sha = _post_run(client, auth)
    assert response.status_code == 202, response.get_data(as_text=True)
    queued = response.get_json()["result"]
    assert queued["status"] == "queued"
    job_id = queued["job_id"]
    assert queued["poll"] == "/api/jobs/%s" % job_id

    # 2. the worker claims over HTTP, runs, and posts back
    assert worker.once() is True, "the worker found no job to claim"

    # 3. the caller polls the product and finds the document
    deadline = time.time() + 60
    body = None
    while time.time() < deadline:
        polled = client.get("/api/jobs/%s" % job_id, headers=auth)
        assert polled.status_code == 200, polled.get_data(as_text=True)
        body = polled.get_json()["result"]
        if body["state"] in (job_queue.DONE, job_queue.FAILED):
            break
        time.sleep(1)

    assert body is not None and body["state"] == job_queue.DONE, body
    document = body["document"]
    assert document["status"] == "completed", document.get("diagnostics")
    assert document["tool"] == "security_lab_deep"
    assert body["image_id"], "the record does not carry the image id"
    assert document["worker"]["package"].endswith("package.apk")
    # The worker checked the bytes against the hash the job carried.
    assert document["worker"]["exit_code"] == 0
    assert document.get("files_examined") == 1
    assert document.get("requests_sent") == 0


def test_the_worker_refuses_a_package_that_is_not_the_one_the_job_names(deployment, client, auth):
    worker_probe = worker_module.Worker(deployment["url"], "worker-e2e", secret=SECRET)
    worker_probe.heartbeat({})
    availability.refresh()
    response, _sha = _post_run(client, auth)
    assert response.status_code == 202
    job_id = response.get_json()["result"]["job_id"]

    worker = worker_probe
    job = worker.claim()
    assert job and job["job_id"] == job_id
    job["package_sha256"] = "0" * 64          # the app names a different package
    with pytest.raises(RuntimeError):
        worker.fetch_package(job)
    # The worker fails the job rather than running bytes nobody vouched for.
    worker.fail(job, "package_mismatch", "the served package did not match the job's hash")
    polled = client.get("/api/jobs/%s" % job_id, headers=auth).get_json()["result"]
    assert polled["state"] == job_queue.FAILED
    assert polled["failure"]["reason"] == "package_mismatch"

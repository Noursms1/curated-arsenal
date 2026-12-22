# -*- coding: utf-8 -*-
"""The package cap and the upload deadline are deployment values, not constants.

What is proved here:

  * the default cap is a size a real package fits. PayPal's and Coinbase's
    Android builds run 60-100 MB, and the artefact intake's 4 MiB is a cap for a
    file to examine, not for a package a hunter brings;
  * a deployment states its own cap and its own body ceiling, and a cap set above
    the ceiling is clamped with both numbers in the refusal rather than silently;
  * the body is read a chunk at a time, so a 100 MB package is never held whole
    in the web process;
  * an upload that does not finish inside its deadline is refused as unfinished,
    leaves no partial file behind, and says which number to raise. A stalled read
    is refused the same way.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time

import pytest
from flask import request as flask_request
from werkzeug.datastructures import FileStorage, MultiDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import runner  # noqa: E402

import app as app_module  # noqa: E402

MIB = 1024 * 1024
# A hundred million bytes is the top of the band a PayPal or Coinbase package
# runs in, and the default cap has to be above it.
A_HUNDRED_MILLION_BYTES = 100 * 1000 * 1000


@pytest.fixture(autouse=True)
def deployment_defaults(monkeypatch):
    """Every test starts from the default deployment, not from the CI machine's."""
    for name in ("VERCEL", app_module.PACKAGE_MAX_ENV, app_module.PACKAGE_BODY_ENV,
                 app_module.UPLOAD_DEADLINE_ENV):
        monkeypatch.delenv(name, raising=False)


class _ChunkedStream:
    """A request body that arrives in pieces, and remembers how it was read.

    `delay` makes the upload slow; `stall_after` makes the connection stop
    sending, which is what a read timeout looks like to the route.
    """

    def __init__(self, blob, chunk=64 * 1024, delay=0.0, stall_after=None):
        self._blob = blob
        self._chunk = chunk
        self._delay = delay
        self._stall_after = stall_after
        self.reads = []
        self.served = 0

    def read(self, size=-1):
        self.reads.append(size)
        if self._stall_after is not None and len(self.reads) > self._stall_after:
            raise TimeoutError("the connection stopped sending")
        if self._delay:
            time.sleep(self._delay)
        if self.served >= len(self._blob):
            return b""
        take = self._chunk if size in (-1, None) else min(size, self._chunk)
        piece = self._blob[self.served:self.served + take]
        self.served += len(piece)
        return piece


def _package(blob):
    """A zip container: the route refuses anything whose first bytes are not one."""
    return b"PK\x03\x04" + blob


def _receive(stream, filename="app.apk"):
    """One upload through the route's intake, with the body the stream gives."""
    with app_module.app.test_request_context("/api/run_tool/apk_surface", method="POST"):
        current = flask_request._get_current_object()
        current.files = MultiDict(
            {"file": FileStorage(stream=stream, filename=filename)})
        return app_module._receive_package()


def _left_behind():
    directory = os.path.join(runner.work_dir(), "packages")
    if not os.path.isdir(directory):
        return []
    return sorted(name for name in os.listdir(directory) if name.startswith(".incoming"))


# --------------------------------------------------------------------------
# The cap is a deployment value
# --------------------------------------------------------------------------
def test_the_default_cap_is_a_size_a_real_package_fits():
    limits = app_module.package_limits()
    assert limits["cap_bytes"] == 128 * MIB
    assert limits["cap_bytes"] > A_HUNDRED_MILLION_BYTES
    # The intake cap for a file to examine is a different number, and a package
    # is not limited to it any more.
    assert limits["cap_bytes"] > 4 * MIB


def test_a_deployment_states_its_own_cap(monkeypatch):
    monkeypatch.setenv(app_module.PACKAGE_MAX_ENV, str(300 * MIB))
    assert app_module.package_limits()["cap_bytes"] == 300 * MIB


def test_the_cap_sits_under_the_body_ceiling():
    limits = app_module.package_limits()
    assert limits["body_ceiling_bytes"] > limits["cap_bytes"]


def test_on_a_serverless_host_the_ceiling_is_the_hosts_own(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    limits = app_module.package_limits()
    assert limits["body_ceiling_bytes"] == app_module.SERVERLESS_BODY_CEILING_BYTES
    # Under the 4.5 MB the platform documents, so the refusal is ours.
    assert limits["body_ceiling_bytes"] < 4_500_000
    assert limits["cap_bytes"] == limits["body_ceiling_bytes"] - app_module.BODY_SLACK_BYTES


def test_a_body_ceiling_stated_by_the_deployment_is_used(monkeypatch):
    monkeypatch.setenv(app_module.PACKAGE_BODY_ENV, str(200 * MIB))
    monkeypatch.setenv(app_module.PACKAGE_MAX_ENV, str(180 * MIB))
    limits = app_module.package_limits()
    assert limits["body_ceiling_bytes"] == 200 * MIB
    assert limits["cap_bytes"] == 180 * MIB


def test_a_cap_above_the_ceiling_is_clamped_and_the_refusal_says_so(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv(app_module.PACKAGE_MAX_ENV, str(100 * MIB))
    limits = app_module.package_limits()
    assert limits["configured_cap_bytes"] == 100 * MIB
    assert limits["cap_bytes"] == limits["body_ceiling_bytes"] - app_module.BODY_SLACK_BYTES

    refusal = app_module._too_large(limits, 5 * MIB)
    assert refusal.code == "package_too_large"
    assert refusal.http_status == 413
    assert refusal.detail["cap_bytes"] == limits["cap_bytes"]
    assert refusal.detail["configured_cap_bytes"] == 100 * MIB
    assert refusal.detail["body_ceiling_bytes"] == limits["body_ceiling_bytes"]
    assert refusal.detail["cap_env"] == app_module.PACKAGE_MAX_ENV
    assert "smaller number is the cap" in refusal.message
    assert app_module.PACKAGE_MAX_ENV in refusal.message
    assert "apk_surface.py --apk" in refusal.message


def test_the_cap_refusal_names_the_size_the_variable_and_the_command_line():
    limits = app_module.package_limits()
    refusal = app_module._too_large(limits, limits["cap_bytes"] + 1)
    assert refusal.detail["cap_mib"] == 128.0
    assert "134217728 bytes" in refusal.message
    assert "128.0 MiB" in refusal.message
    assert app_module.PACKAGE_MAX_ENV in refusal.message
    assert "python data/scripts/apk_surface.py --apk <file> --json" in refusal.message


def test_a_package_at_the_cap_is_accepted_and_one_byte_over_is_refused(monkeypatch):
    blob = _package(b"\x00" * 4096)
    monkeypatch.setenv(app_module.PACKAGE_MAX_ENV, str(len(blob)))

    record = _receive(_ChunkedStream(blob))
    assert record["size"] == len(blob)
    assert record["sha256"] == hashlib.sha256(blob).hexdigest()

    with pytest.raises(app_module.ApiDenied) as caught:
        _receive(_ChunkedStream(blob + b"\x00"))
    assert caught.value.code == "package_too_large"
    assert caught.value.detail["cap_bytes"] == len(blob)
    assert _left_behind() == []


# --------------------------------------------------------------------------
# The body is streamed
# --------------------------------------------------------------------------
def test_the_body_is_read_a_chunk_at_a_time_and_never_whole():
    blob = _package(os.urandom(3 * MIB))
    stream = _ChunkedStream(blob, chunk=256 * 1024)

    record = _receive(stream)

    assert record["size"] == len(blob)
    assert record["sha256"] == hashlib.sha256(blob).hexdigest()
    # Every read asked for one chunk, and the body took more than one read: the
    # route never asks for the whole body, which is what streaming means here.
    assert len(stream.reads) > 3
    assert max(stream.reads) == app_module.PACKAGE_CHUNK_BYTES
    assert record["size"] > app_module.PACKAGE_CHUNK_BYTES


# --------------------------------------------------------------------------
# The deadline
# --------------------------------------------------------------------------
def test_an_upload_that_does_not_finish_inside_the_deadline_is_refused(monkeypatch):
    monkeypatch.setenv(app_module.UPLOAD_DEADLINE_ENV, "1")
    stream = _ChunkedStream(_package(b"\x00" * (2 * MIB)), chunk=64 * 1024, delay=0.25)

    with pytest.raises(app_module.ApiDenied) as caught:
        _receive(stream)

    refusal = caught.value
    assert refusal.code == "upload_deadline_exceeded"
    assert refusal.http_status == 408
    assert refusal.detail["deadline_seconds"] == 1
    assert refusal.detail["bytes_received"] > 0
    assert "did not finish within the 1 seconds" in refusal.message
    assert "apk_surface.py --apk" in refusal.message
    assert _left_behind() == [], "a refused upload left a partial file behind"


def test_a_read_that_stops_sending_is_refused_as_unfinished():
    stream = _ChunkedStream(_package(b"\x00" * (2 * MIB)), chunk=64 * 1024, stall_after=2)

    with pytest.raises(app_module.ApiDenied) as caught:
        _receive(stream)

    assert caught.value.code == "upload_deadline_exceeded"
    assert caught.value.detail["bytes_received"] > 0
    assert _left_behind() == []


def test_the_deadline_is_a_deployment_value(monkeypatch):
    monkeypatch.setenv(app_module.UPLOAD_DEADLINE_ENV, "600")
    assert app_module.upload_deadline_seconds() == 600
    monkeypatch.delenv(app_module.UPLOAD_DEADLINE_ENV)
    assert app_module.upload_deadline_seconds() == app_module.UPLOAD_DEADLINE_DEFAULT_SECONDS


# --------------------------------------------------------------------------
# The report a real package produces
# --------------------------------------------------------------------------
def test_the_output_cap_fits_the_report_a_real_package_produces():
    # The 118 MB Signal build prints about 13 MB of JSON. A cap under that cut
    # the report, and a cut report is refused rather than read as a result.
    assert runner.max_output_bytes() == 32 * MIB
    assert runner.max_output_bytes() > 13 * MIB


def test_the_output_cap_is_a_deployment_value(tmp_path, monkeypatch):
    script = tmp_path / "loud.py"
    script.write_text(
        "import json, sys\n"
        "sys.stdout.write(json.dumps({'blob': 'x' * 20000}))\n"
    )

    monkeypatch.setenv("ARSENAL_TOOL_OUTPUT_BYTES", "1000")
    cut = runner.run_tool(str(script), [])
    assert cut["stdout_truncated"] is True
    payload = json.loads(cut["stdout"])
    assert payload["truncated"] is True
    assert payload["bytes_kept"] <= 1000

    monkeypatch.setenv("ARSENAL_TOOL_OUTPUT_BYTES", "40000")
    kept = runner.run_tool(str(script), [])
    assert kept["stdout_truncated"] is False
    assert json.loads(kept["stdout"])["blob"] == "x" * 20000


def test_the_deadline_applies_to_the_reads_that_wait_for_the_network():
    """The view never sees the slow part: the framework parses the body first.

    So the deadline has to sit on the input stream, not in the view. This is the
    wrapper that does it, with a stream that answers slowly.
    """

    class _Slow:
        def __init__(self):
            self.calls = 0

        def read(self, size=-1):
            self.calls += 1
            time.sleep(0.3)
            return b"x" * 8

    reader = app_module._DeadlineReader(_Slow(), 1)

    with pytest.raises(app_module.ApiDenied) as caught:
        for _ in range(10):
            reader.read(16)

    assert caught.value.code == "upload_deadline_exceeded"
    assert caught.value.http_status == 408
    assert caught.value.detail["deadline_seconds"] == 1
    assert caught.value.detail["bytes_received"] > 0


def test_the_body_is_bounded_before_any_route_reads_it():
    hooks = app_module.app.before_request_funcs.get(None) or []
    assert app_module._bound_the_request_body in hooks
    handlers = app_module.app.error_handler_spec[None][None]
    assert app_module.ApiDenied in handlers

"""The artefact routes: upload, identity, bind, fetch, and every refusal.

Each refusal is asserted by its code, because a caller acts on the code. The
identity step is asserted to be a separate request: the upload answers without
an identity, and only the identity route fills it in.
"""

import hashlib
import io
import time
from datetime import datetime

import pytest

from conftest import TEST_KEY
from tests.artefact_fixtures import apk_bytes

PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
PACKAGE = "com.example.app"


@pytest.fixture(autouse=True)
def artefact_env(monkeypatch, tmp_path):
    monkeypatch.setenv("ARSENAL_ARTEFACT_DIR", str(tmp_path / "artefacts"))
    monkeypatch.setenv("ARSENAL_ARTEFACT_SECRET", "test-fetch-secret")
    monkeypatch.delenv("ARSENAL_ARTEFACT_STORE", raising=False)


def _upload(client, auth, data, filename="app.apk", provenance="hunter_upload", **form):
    payload = {"file": (io.BytesIO(data), filename), "provenance": provenance}
    payload.update(form)
    return client.post("/api/artefacts", data=payload, headers=auth,
                       content_type="multipart/form-data")


def _result(response):
    body = response.get_json()
    assert body is not None, response.get_data(as_text=True)
    return body


def test_an_upload_without_a_file_is_refused(client, auth):
    response = client.post("/api/artefacts", data={"provenance": "hunter_upload"}, headers=auth,
                           content_type="multipart/form-data")

    assert response.status_code == 400
    assert _result(response)["error"]["code"] == "file_required"


def test_an_upload_without_a_provenance_is_refused(client, auth):
    response = _upload(client, auth, PNG, provenance="")

    assert response.status_code == 400
    assert _result(response)["error"]["code"] == "provenance_required"


def test_an_upload_of_an_unaccepted_type_is_refused(client, auth):
    response = _upload(client, auth, b"MZ\x90\0" + b"\0" * 64, filename="tool.exe")

    assert response.status_code == 415
    assert _result(response)["error"]["code"] == "unsupported_type"


def test_an_upload_over_the_cap_is_refused_with_the_cap_in_the_answer(client, auth):
    from engine import artefacts

    response = _upload(client, auth, PNG + b"\0" * artefacts.MAX_ARTEFACT_BYTES)

    assert response.status_code == 413
    assert _result(response)["error"]["code"] == "artefact_too_large"


def test_an_upload_returns_a_record_and_does_not_extract_identity(client, auth):
    payload = apk_bytes(package=PACKAGE)
    response = _upload(client, auth, payload)

    assert response.status_code == 200
    record = _result(response)["result"]["artefact"]
    # The record's digest is checked against the bytes that were sent, not against a
    # second build of the same fixture: two builds are two files, and comparing a
    # record with one it was not made from measures the builder, not the record.
    assert record["sha256"] == hashlib.sha256(payload).hexdigest()
    assert record["size"] == len(payload)
    assert record["provenance_strength"] == "weak"
    assert record["identity"] is None
    assert record["opened"] is False


def _clock(monkeypatch, moment):
    """Make zipfile's clock read `moment`, the way a build inside the job would."""
    monkeypatch.setattr(time, "localtime", lambda *args: (
        moment.year, moment.month, moment.day,
        moment.hour, moment.minute, moment.second, 0, 0, -1))


def test_the_apk_fixture_is_the_same_bytes_whatever_the_clock_says(monkeypatch):
    """The failure of 2026-12-24, made deterministic.

    `zipfile.writestr` stamped the entry with `time.localtime()`, so two builds of the
    same fixture two seconds apart were two different files. The 3.12 job built the
    fixture at 18:05:20Z, uploaded it, and built it again at 18:05:22Z to compute the
    digest it expected: `8cd3e6493555b31b393757e2fbb03f0618829ebf4d1beed5dad308ffbf86678e`
    and `b96b0d8c97e56f24ba94a1bfae3336d3467b71f86fc799888d675d0181cfb4d5`, one DOS
    time tick apart. This is that pair, built on demand.
    """
    _clock(monkeypatch, datetime(2026, 12, 24, 18, 5, 20))
    first = apk_bytes(package=PACKAGE)
    _clock(monkeypatch, datetime(2026, 12, 24, 18, 5, 22))
    second = apk_bytes(package=PACKAGE)

    assert first == second, (
        "the fixture carries the wall clock: %s at 18:05:20Z, %s at 18:05:22Z"
        % (hashlib.sha256(first).hexdigest(), hashlib.sha256(second).hexdigest()))


def test_the_record_hash_is_the_digest_of_the_bytes_that_were_sent(client, auth, monkeypatch):
    """A record is compared with the bytes it was made from, whenever they were built."""
    _clock(monkeypatch, datetime(2026, 12, 24, 18, 5, 20))
    payload = apk_bytes(package=PACKAGE)
    record = _result(_upload(client, auth, payload))["result"]["artefact"]

    _clock(monkeypatch, datetime(2026, 12, 24, 18, 5, 22))
    rebuilt = apk_bytes(package=PACKAGE)

    assert record["sha256"] == hashlib.sha256(payload).hexdigest()
    assert record["size"] == len(payload)
    assert rebuilt == payload


def test_identity_is_a_separate_step_that_fills_the_record(client, auth):
    upload = _upload(client, auth, apk_bytes(package=PACKAGE))
    artefact_id = _result(upload)["result"]["artefact"]["artefact_id"]

    identity = client.post("/api/artefacts/%s/identity" % artefact_id, headers=auth)

    assert identity.status_code == 200
    result = _result(identity)["result"]
    assert result["identity"]["state"] == "ok"
    assert result["identity"]["package"] == PACKAGE

    bind = client.post("/api/artefacts/%s/bind" % artefact_id, headers=auth,
                       json={"package": PACKAGE})
    assert _result(bind)["result"]["binding"]["verdict"] == "bound"


def test_identity_for_an_unknown_artefact_is_a_404(client, auth):
    response = client.post("/api/artefacts/art_missing/identity", headers=auth)

    assert response.status_code == 404
    assert _result(response)["error"]["code"] == "artefact_not_found"


def test_a_binding_mismatch_is_refused_before_anything_runs(client, auth):
    upload = _upload(client, auth, apk_bytes(package=PACKAGE))
    artefact_id = _result(upload)["result"]["artefact"]["artefact_id"]
    client.post("/api/artefacts/%s/identity" % artefact_id, headers=auth)

    response = client.post("/api/artefacts/%s/bind" % artefact_id, headers=auth,
                           json={"package": "com.other.app"})

    assert response.status_code == 200
    verdict = _result(response)["result"]["binding"]
    assert verdict["verdict"] == "refused"
    assert verdict["reason"] == "package_mismatch"
    assert verdict["allowed"] is False


def test_no_reference_is_cannot_determine_unless_the_caller_asks_for_a_weaker_basis(client, auth):
    upload = _upload(client, auth, apk_bytes(package=PACKAGE))
    artefact_id = _result(upload)["result"]["artefact"]["artefact_id"]
    client.post("/api/artefacts/%s/identity" % artefact_id, headers=auth)

    strict = client.post("/api/artefacts/%s/bind" % artefact_id, headers=auth, json={})
    weaker = client.post("/api/artefacts/%s/bind" % artefact_id, headers=auth,
                         json={"allow_unverified": True})

    assert _result(strict)["result"]["binding"]["allowed"] is False
    allowed = _result(weaker)["result"]
    assert allowed["binding"]["allowed"] is True
    assert allowed["binding"]["basis"] == "uploaded_artefact"
    assert "not proven to be the program's application" in allowed["bundle_sentence"]


def test_a_fetch_url_carries_the_bytes_and_nothing_else_does(client, auth):
    data = apk_bytes(package=PACKAGE)
    upload = _upload(client, auth, data)
    artefact_id = _result(upload)["result"]["artefact"]["artefact_id"]

    issued = client.post("/api/artefacts/%s/fetch" % artefact_id, headers=auth)

    assert issued.status_code == 200
    link = _result(issued)["result"]
    url = "%s?token=%s&expires=%d" % (link["path"], link["token"], link["expires_at"])
    fetched = client.get(url)
    assert fetched.status_code == 200
    assert fetched.data == data

    denied = client.get(link["path"])
    assert denied.status_code == 403
    assert _result(denied)["error"]["code"] == "fetch_denied"


def test_a_fetch_url_for_another_artefact_is_refused(client, auth):
    first = _result(_upload(client, auth, apk_bytes(package="com.one.app")))["result"]["artefact"]
    second = _result(_upload(client, auth, apk_bytes(package="com.two.app")))["result"]["artefact"]

    issued = _result(client.post("/api/artefacts/%s/fetch" % first["artefact_id"], headers=auth))["result"]

    stolen = client.get("/api/artefacts/%s/content?token=%s&expires=%d"
                        % (second["artefact_id"], issued["token"], issued["expires_at"]))
    assert stolen.status_code == 403
    assert _result(stolen)["error"]["code"] == "fetch_denied"


def test_an_expired_fetch_url_is_refused(client, auth):
    artefact = _result(_upload(client, auth, PNG))["result"]["artefact"]
    issued = _result(client.post("/api/artefacts/%s/fetch" % artefact["artefact_id"], headers=auth))["result"]

    expired = client.get("/api/artefacts/%s/content?token=%s&expires=%d"
                         % (artefact["artefact_id"], issued["token"], issued["expires_at"] - 10_000))
    assert expired.status_code == 403
    assert _result(expired)["error"]["code"] in ("fetch_expired", "fetch_denied")


def test_the_upload_route_needs_a_key(client):
    response = client.post("/api/artefacts", data={"provenance": "hunter_upload"},
                           content_type="multipart/form-data")

    assert response.status_code == 401
    assert _result(response)["error"]["code"] == "unauthorized"

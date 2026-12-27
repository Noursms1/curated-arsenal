# -*- coding: utf-8 -*-
"""An artefact id is not a permission, and a session list is not a directory.

The defect these hold shut: every artefact route looked a record up by id alone,
so any valid key that held an id could read another caller's artefact, and the
fetch route would mint the short-lived token that serves its bytes. `GET
/api/sessions` listed the deployment's sessions filtered only by program, and a
program is public, so any key could read every caller's session labels.

Runs already answered this way - a non-owner gets a 404 - so the rule here is
the same rule, on the same helpers: a caller reads its own, the admin view reads
every one, and a record with no owner is admin-only until it is claimed.
"""
from __future__ import annotations

import base64
import io
import json

import pytest

from conftest import ADMIN_SECRET, PROGRAM, SCOPE_HOST

KEY_A = "key-a-0123456789abcdefghijklmn"
KEY_B = "key-b-0123456789abcdefghijklmn"
AUTH_A = {"X-Arsenal-Key": KEY_A}
AUTH_B = {"X-Arsenal-Key": KEY_B}

PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32


@pytest.fixture(autouse=True)
def artefact_env(monkeypatch, tmp_path):
    monkeypatch.setenv("ARSENAL_ARTEFACT_DIR", str(tmp_path / "artefacts"))
    monkeypatch.setenv("ARSENAL_ARTEFACT_SECRET", "test-fetch-secret")
    monkeypatch.delenv("ARSENAL_ARTEFACT_STORE", raising=False)
    monkeypatch.setenv("ARSENAL_ADMIN_SECRET", ADMIN_SECRET)
    monkeypatch.setenv("ARSENAL_SESSION_KEY",
                       base64.urlsafe_b64encode(b"k" * 32).decode())


@pytest.fixture
def two_keys(client, tmp_path):
    """A client whose key store holds two callers, so ownership can be tested."""
    from app import app
    from engine.keys import KeyStore, hash_key

    payload = {
        "version": 1,
        "keys": [
            {"label": "caller-a", "sha256": hash_key(KEY_A),
             "created_at": "2026-12-22T08:00:00.000Z", "revoked": False},
            {"label": "caller-b", "sha256": hash_key(KEY_B),
             "created_at": "2026-12-22T08:00:00.000Z", "revoked": False},
        ],
    }
    path = tmp_path / "two_keys.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    app.config["ARSENAL_KEY_STORE"] = KeyStore(str(path))
    yield client


def _upload(client, headers, data=PNG, filename="shot.png", provenance="hunter_upload"):
    payload = {"file": (io.BytesIO(data), filename), "provenance": provenance}
    response = client.post("/api/artefacts", data=payload, headers=headers,
                           content_type="multipart/form-data")
    assert response.status_code == 200, response.get_data(as_text=True)
    return response.get_json()["result"]["artefact"]


# -- another caller's artefact is not readable -----------------------------


def test_a_second_key_cannot_read_another_callers_artefact(two_keys):
    """The id is the only thing the second key needs today. It stops being enough."""
    record = _upload(two_keys, AUTH_A)
    artefact_id = record["artefact_id"]

    identity = two_keys.post("/api/artefacts/%s/identity" % artefact_id, json={},
                             headers=AUTH_B)
    bind = two_keys.post("/api/artefacts/%s/bind" % artefact_id, json={}, headers=AUTH_B)
    fetch = two_keys.post("/api/artefacts/%s/fetch" % artefact_id, json={}, headers=AUTH_B)

    assert identity.status_code == 404, identity.get_data(as_text=True)
    assert bind.status_code == 404, bind.get_data(as_text=True)
    assert fetch.status_code == 404, fetch.get_data(as_text=True)
    assert fetch.get_json()["error"]["code"] == "artefact_not_found"


def test_the_owner_still_reads_its_own_artefact(two_keys):
    """The check is ownership, not a blanket refusal."""
    record = _upload(two_keys, AUTH_A)
    artefact_id = record["artefact_id"]

    fetch = two_keys.post("/api/artefacts/%s/fetch" % artefact_id, json={}, headers=AUTH_A)

    assert fetch.status_code == 200, fetch.get_data(as_text=True)
    assert fetch.get_json()["result"]["token"]


def test_an_artefact_with_no_owner_is_admin_only(two_keys, tmp_path):
    """A record from before ownership existed belongs to nobody, so no caller reads it."""
    from engine import artefacts

    record = artefacts.receive(PNG, provenance="hunter_upload",
                               provider=artefacts.storage_from_env())
    assert record["owner"] is None
    artefacts.ArtefactBook().add(record)

    refused = two_keys.post("/api/artefacts/%s/fetch" % record["artefact_id"], json={},
                            headers=AUTH_A)
    assert refused.status_code == 404, refused.get_data(as_text=True)


def test_the_admin_claim_gives_the_ownerless_artefacts_to_one_caller(two_keys):
    """The admin says whose an unowned artefact is, once, and then its owner reads it."""
    from engine import artefacts

    record = artefacts.receive(PNG, provenance="hunter_upload",
                               provider=artefacts.storage_from_env())
    artefacts.ArtefactBook().add(record)

    claimed = two_keys.post("/api/admin/artefacts/claim", json={"label": "caller-a"},
                            headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert claimed.status_code == 200, claimed.get_data(as_text=True)
    assert claimed.get_json()["result"]["artefacts_claimed"] == 1

    now_readable = two_keys.post("/api/artefacts/%s/fetch" % record["artefact_id"], json={},
                                 headers=AUTH_A)
    assert now_readable.status_code == 200, now_readable.get_data(as_text=True)

    again = two_keys.post("/api/admin/artefacts/claim", json={"label": "caller-a"},
                          headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert again.get_json()["result"]["artefacts_claimed"] == 0


# -- the session list is a caller's own ------------------------------------


def _store_session(client, headers, label, monkeypatch, program=PROGRAM, host=SCOPE_HOST):
    """Store a session for one caller, with the server's proof stubbed.

    The proof is a fetch of the page with and without the material, which no test
    can make; what this file is about is who may read the row afterwards.
    """
    from engine import sessions

    def _proof(payload, verify=None):
        return {"authenticated": True, "url": (verify or {}).get("url"), "status": 200,
                "anonymous_status": 401}

    monkeypatch.setattr(sessions, "prove_material", _proof)
    return client.post("/api/sessions",
                       json={"label": label, "program": program, "host": host,
                             "cookies": {"session": "abc"}, "account_owned": True,
                             "verify": {"url": "https://%s/account" % host}},
                       headers=headers)


def test_a_second_key_does_not_see_another_callers_sessions(two_keys, monkeypatch):
    """A program is public; filtering by it listed every caller's sessions."""
    first = _store_session(two_keys, AUTH_A, "caller a session", monkeypatch)
    assert first.status_code == 200, first.get_data(as_text=True)

    listing = two_keys.get("/api/sessions?program=%s" % PROGRAM, headers=AUTH_B)
    assert listing.status_code == 200, listing.get_data(as_text=True)
    labels = [row["label"] for row in listing.get_json()["result"]["sessions"]]
    assert "caller a session" not in labels, labels

    mine = two_keys.get("/api/sessions?program=%s" % PROGRAM, headers=AUTH_A)
    assert "caller a session" in [row["label"] for row in mine.get_json()["result"]["sessions"]]


# -- storing a label is not a way to acquire it ----------------------------


def test_storing_a_label_another_caller_holds_is_refused(two_keys, monkeypatch):
    """The label is the store's key, so a save under someone else's label is an overwrite.

    Without this, a caller that knows a label - and the program and host, both
    public - replaces another caller's sealed session, and the sign-in it carries,
    with its own. The refusal is named, and the row is untouched.
    """
    first = _store_session(two_keys, AUTH_A, "shared label", monkeypatch)
    assert first.status_code == 200, first.get_data(as_text=True)

    taken = _store_session(two_keys, AUTH_B, "shared label", monkeypatch)
    assert taken.status_code == 409, taken.get_data(as_text=True)
    assert taken.get_json()["error"]["detail"]["reason"] == "label_unavailable"

    mine = two_keys.get("/api/sessions?program=%s" % PROGRAM, headers=AUTH_A)
    rows = {row["label"]: row for row in mine.get_json()["result"]["sessions"]}
    assert rows["shared label"]["owner"]["label"] == "caller-a", rows["shared label"]

    other = two_keys.get("/api/sessions?program=%s" % PROGRAM, headers=AUTH_B)
    assert "shared label" not in [row["label"] for row in other.get_json()["result"]["sessions"]]


def test_a_session_from_before_ownership_cannot_be_taken_by_storing_its_label(two_keys,
                                                                          monkeypatch):
    """An ownerless session stays admin-only: no caller acquires it by re-using the name."""
    from engine import sessions

    store = sessions.SessionStore()
    document = store._load()
    document["sessions"]["old label"] = {
        "label": "old label", "program": PROGRAM, "host": SCOPE_HOST, "owner": None,
        "sealed": "material-recorded-before-owners-existed",
        "verified": {"authenticated": True}, "account_owned": True,
    }
    store._save(document)

    refused = _store_session(two_keys, AUTH_B, "old label", monkeypatch)
    assert refused.status_code == 409, refused.get_data(as_text=True)
    assert refused.get_json()["error"]["detail"]["reason"] == "label_unavailable"

    kept = store._load()["sessions"]["old label"]
    assert kept["owner"] is None
    assert kept["sealed"] == "material-recorded-before-owners-existed"


def test_a_second_caller_cannot_delete_another_callers_session(two_keys, monkeypatch):
    """Deleting by label was the same missing check as reading by it, on a write."""
    stored = _store_session(two_keys, AUTH_A, "keep me", monkeypatch)
    assert stored.status_code == 200, stored.get_data(as_text=True)

    refused = two_keys.delete("/api/sessions?label=keep%20me", headers=AUTH_B)
    assert refused.status_code == 404, refused.get_data(as_text=True)

    still = two_keys.get("/api/sessions?program=%s" % PROGRAM, headers=AUTH_A)
    assert "keep me" in [row["label"] for row in still.get_json()["result"]["sessions"]]

    own = two_keys.delete("/api/sessions?label=keep%20me", headers=AUTH_A)
    assert own.status_code == 200, own.get_data(as_text=True)
    assert own.get_json()["result"]["deleted"] is True


# -- an assignment is written down, and moves only what has no owner --------


def test_the_claim_records_who_when_and_to_whom(two_keys):
    """An assignment nobody can look up afterwards is a change to the records."""
    from engine import artefacts

    record = artefacts.receive(PNG, provenance="hunter_upload",
                               provider=artefacts.storage_from_env())
    artefacts.ArtefactBook().add(record)

    claimed = two_keys.post("/api/admin/artefacts/claim", json={"label": "caller-a"},
                            headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert claimed.status_code == 200, claimed.get_data(as_text=True)
    assignment = claimed.get_json()["result"]["assignment"]
    assert assignment["actor"], assignment
    assert assignment["at"], assignment
    assert assignment["owner"]["label"] == "caller-a", assignment
    assert record["artefact_id"] in assignment["artefact_ids"], assignment

    kept = artefacts.ArtefactBook()._load()["claims"]
    assert kept[-1] == assignment


def test_the_claim_does_not_move_an_artefact_that_already_has_an_owner(two_keys):
    """Assigning an ownerless artefact is not a way to take an owned one."""
    mine = _upload(two_keys, AUTH_A)
    claimed = two_keys.post("/api/admin/artefacts/claim", json={"label": "caller-b"},
                            headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert claimed.status_code == 200, claimed.get_data(as_text=True)
    assert claimed.get_json()["result"]["artefacts_claimed"] == 0
    assert claimed.get_json()["result"]["assignment"] is None

    still_mine = two_keys.post("/api/artefacts/%s/identity" % mine["artefact_id"], json={},
                               headers=AUTH_A)
    assert still_mine.status_code == 200, still_mine.get_data(as_text=True)
    not_theirs = two_keys.post("/api/artefacts/%s/identity" % mine["artefact_id"], json={},
                               headers=AUTH_B)
    assert not_theirs.status_code == 404, not_theirs.get_data(as_text=True)


def test_the_claim_refuses_a_label_that_is_not_a_caller(two_keys):
    """A typo would write an owner no key can match, and the artefacts would belong to nobody."""
    from engine import artefacts

    record = artefacts.receive(PNG, provenance="hunter_upload",
                               provider=artefacts.storage_from_env())
    artefacts.ArtefactBook().add(record)

    refused = two_keys.post("/api/admin/artefacts/claim", json={"label": "nobody by that name"},
                            headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert refused.status_code == 400, refused.get_data(as_text=True)
    assert refused.get_json()["error"]["detail"]["reason"] == "unknown_caller"
    assert artefacts.ArtefactBook().get(record["artefact_id"])["owner"] is None


def test_both_label_conflicts_answer_one_code_and_one_shape(two_keys, monkeypatch):
    """Two codes would say which it is: someone else's, or a session from before owners.

    That is the existence this surface answers 404 to everywhere else, so the
    refusal is one code and one sentence, and it does not name the case.
    """
    from engine import sessions

    assert _store_session(two_keys, AUTH_A, "taken by a caller", monkeypatch).status_code == 200

    store = sessions.SessionStore()
    document = store._load()
    document["sessions"]["from before owners"] = {
        "label": "from before owners", "program": PROGRAM, "host": SCOPE_HOST, "owner": None,
        "sealed": "material-recorded-before-owners-existed",
        "verified": {"authenticated": True}, "account_owned": True,
    }
    store._save(document)

    theirs = _store_session(two_keys, AUTH_B, "taken by a caller", monkeypatch)
    old = _store_session(two_keys, AUTH_B, "from before owners", monkeypatch)
    assert theirs.status_code == old.status_code == 409

    first, second = theirs.get_json()["error"], old.get_json()["error"]
    assert first["code"] == second["code"] == "invalid_request"
    assert first["detail"]["reason"] == second["detail"]["reason"] == "label_unavailable"
    assert first["message"].replace("taken by a caller", "LABEL") == \
        second["message"].replace("from before owners", "LABEL"), (first["message"], second["message"])


def test_a_second_caller_cannot_delete_another_callers_session_through_the_path(two_keys,
                                                                             monkeypatch):
    """The path form runs the same checked code as the query form; this says so."""
    stored = _store_session(two_keys, AUTH_A, "keep me too", monkeypatch)
    assert stored.status_code == 200, stored.get_data(as_text=True)

    refused = two_keys.delete("/api/sessions/keep%20me%20too", headers=AUTH_B)
    assert refused.status_code == 404, refused.get_data(as_text=True)

    still = two_keys.get("/api/sessions?program=%s" % PROGRAM, headers=AUTH_A)
    assert "keep me too" in [row["label"] for row in still.get_json()["result"]["sessions"]]

"""Intake: what is stored, what is refused, and what a fetch token may do.

Every refusal here is a code, not a message, because the caller acts on it.
"""

import json

import pytest

from engine import artefacts

PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32


def test_intake_hashes_and_stores_the_bytes_without_opening_them(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))

    record = artefacts.receive(
        PNG,
        provenance="hunter_upload",
        source_reference="https://example.test/app.png",
        filename="app.png",
        provider=store,
    )

    assert record["sha256"] == artefacts.sha256_of(PNG)
    assert record["size"] == len(PNG)
    assert record["detected_type"] == "png"
    assert record["provenance_strength"] == "weak"
    assert record["opened"] is False
    assert record["identity"] is None
    assert store.get(artefacts.QUARANTINE, record["stored_key"]) == PNG


def _stored_objects(root):
    """What the store holds, with no directory counted as an object.

    The provider makes an area's directory on its first write, so a refusal
    leaves no directory either; both are "nothing was stored".
    """
    directory = root / artefacts.QUARANTINE
    return sorted(entry.name for entry in directory.iterdir()) if directory.is_dir() else []


def test_provenance_decides_the_strength_and_is_required(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))

    provided = artefacts.receive(PNG, provenance="program_provided", provider=store)
    stored = artefacts.receive(PNG, provenance="store", provider=store)

    assert provided["provenance_strength"] == "strong"
    assert stored["provenance_strength"] == "strong"
    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.receive(PNG, provenance="a friend sent it", provider=store)
    assert refused.value.code == "provenance_required"


def test_an_upload_over_the_cap_is_refused_before_it_is_stored(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    oversized = PNG + b"\0" * (artefacts.MAX_ARTEFACT_BYTES + 1)

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.receive(oversized, provenance="hunter_upload", provider=store)

    assert refused.value.code == "artefact_too_large"
    assert refused.value.http_status == 413
    assert _stored_objects(tmp_path) == []


def test_a_type_this_build_does_not_accept_is_refused_and_nothing_is_stored(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.receive(b"MZ\x90\0" + b"\0" * 64, provenance="hunter_upload", provider=store)

    assert refused.value.code == "unsupported_type"
    assert refused.value.http_status == 415
    assert _stored_objects(tmp_path) == []


def test_the_type_comes_from_the_bytes_not_from_the_name(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))

    record = artefacts.receive(PNG, provenance="hunter_upload", filename="payload.apk",
                               declared_type="apk", provider=store)

    assert record["detected_type"] == "png"
    assert record["declared_type"] == "apk"
    assert record["declared_type_note"] == "declared 'apk', detected 'png'"


def test_an_empty_upload_is_refused(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.receive(b"", provenance="hunter_upload", provider=store)

    assert refused.value.code == "empty_artefact"


def test_a_fetch_token_is_bound_to_the_artefact_and_to_its_window(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store, now=1_000_000)

    issued = artefacts.signed_fetch(record, secret="s3cret", now=1_000_000)
    artefacts.verify_fetch(record, issued["token"], issued["expires_at"], secret="s3cret", now=1_000_100)

    with pytest.raises(artefacts.ArtefactError) as expired:
        artefacts.verify_fetch(record, issued["token"], issued["expires_at"], secret="s3cret", now=1_000_000 + 301)
    assert expired.value.code == "fetch_expired"

    other = dict(record, artefact_id="art_other")
    with pytest.raises(artefacts.ArtefactError) as denied:
        artefacts.verify_fetch(other, issued["token"], issued["expires_at"], secret="s3cret", now=1_000_100)
    assert denied.value.code == "fetch_denied"

    with pytest.raises(artefacts.ArtefactError):
        artefacts.verify_fetch(record, "not-a-token", issued["expires_at"], secret="s3cret", now=1_000_100)


def test_a_fetch_token_needs_a_secret_and_says_which_one_is_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("ARSENAL_ARTEFACT_SECRET", raising=False)
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store)

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.signed_fetch(record)

    assert refused.value.code == "fetch_secret_missing"
    assert refused.value.http_status == 503


def test_a_remote_store_is_not_guessed_at(monkeypatch):
    monkeypatch.setenv("ARSENAL_ARTEFACT_STORE", "s3")

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.storage_from_env()

    assert refused.value.code == "store_not_configured"
    assert refused.value.http_status == 503


class _MemoryStore:
    """The state-store interface the app uses: load_doc / save_doc."""

    def __init__(self):
        self.data = None

    def load_doc(self):
        return self.data

    def save_doc(self, doc):
        self.data = doc


def test_the_record_survives_separately_from_the_bytes(tmp_path):
    book = artefacts.ArtefactBook(store=_MemoryStore())
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="program_provided", provider=store)

    book.add(record)
    fetched = book.get(record["artefact_id"])

    assert fetched["sha256"] == record["sha256"]
    assert fetched["provenance"] == "program_provided"
    assert book.get("art_missing") is None


def test_the_record_keeps_the_strength_of_its_provenance_after_a_round_trip(tmp_path):
    memory = _MemoryStore()
    book = artefacts.ArtefactBook(store=memory)
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store)
    book.add(record)

    assert memory.data["artefacts"][0]["provenance_strength"] == "weak"


# ------------------------------------------------------- the storage provider

def test_the_key_is_the_content_hash(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))

    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store)

    assert record["stored_key"] == artefacts.sha256_of(PNG)
    assert store.exists(artefacts.QUARANTINE, record["sha256"])


def test_quarantine_and_the_vault_are_two_areas_and_a_key_in_one_is_not_in_the_other(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store)

    assert store.exists(artefacts.QUARANTINE, record["sha256"])
    assert not store.exists(artefacts.VAULT, record["sha256"])

    promoted = artefacts.promote(store, record)

    assert promoted["area"] == artefacts.VAULT
    assert store.exists(artefacts.VAULT, record["sha256"])
    assert store.get(artefacts.VAULT, record["sha256"]) == PNG
    assert store.exists(artefacts.QUARANTINE, record["sha256"])


def test_promote_refuses_when_the_quarantine_copy_is_not_the_received_bytes(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store)
    store.put(artefacts.QUARANTINE, record["sha256"], b"different bytes")

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.promote(store, record)

    assert refused.value.code == "hash_mismatch"
    assert not store.exists(artefacts.VAULT, record["sha256"])


def test_the_fetch_verifies_the_hash_before_handing_the_bytes_on(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store)

    assert artefacts.fetch_verified(store, record) == PNG

    store.put(artefacts.QUARANTINE, record["sha256"], PNG + b"tampered")
    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.fetch_verified(store, record)
    assert refused.value.code == "hash_mismatch"
    assert refused.value.http_status == 409


def test_the_web_token_never_serves_the_vault(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store)

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.signed_fetch(record, area=artefacts.VAULT, secret="s3cret")

    assert refused.value.code == "vault_not_served"
    assert refused.value.http_status == 403


def test_a_token_issued_for_quarantine_does_not_verify_for_the_vault(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    record = artefacts.receive(PNG, provenance="hunter_upload", provider=store, now=1_000_000)
    issued = artefacts.signed_fetch(record, secret="s3cret", now=1_000_000)

    with pytest.raises(artefacts.ArtefactError) as refused:
        artefacts.verify_fetch(record, issued["token"], issued["expires_at"],
                               area=artefacts.VAULT, secret="s3cret", now=1_000_100)

    assert refused.value.code == "fetch_denied"


def test_the_local_provider_cannot_presign_and_says_so(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))

    with pytest.raises(artefacts.ArtefactError) as refused:
        store.presign_get(artefacts.QUARANTINE, "a" * 64, 300)

    assert refused.value.code == "presign_not_supported"
    assert refused.value.http_status == 501


def test_the_quarantine_rule_expires_objects_and_the_vault_is_not_on_that_clock(tmp_path):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    old = artefacts.receive(PNG, provenance="hunter_upload", provider=store)
    fresh = artefacts.receive(b"%PDF-1.4 fresh", provenance="hunter_upload", provider=store)
    artefacts.promote(store, old)

    ancient = 1_000_000.0
    now = ancient + (artefacts.QUARANTINE_RETENTION_DAYS + 1) * 86400
    import os
    os.utime(os.path.join(str(tmp_path), artefacts.QUARANTINE, old["sha256"]), (ancient, ancient))
    os.utime(os.path.join(str(tmp_path), artefacts.QUARANTINE, fresh["sha256"]), (now, now))

    removed = store.prune(now=now)

    assert removed == [old["sha256"]]
    assert not store.exists(artefacts.QUARANTINE, old["sha256"])
    assert store.exists(artefacts.QUARANTINE, fresh["sha256"])
    assert store.exists(artefacts.VAULT, old["sha256"])


def test_the_lifecycle_rule_is_data_with_both_retentions_in_it():
    rules = artefacts.lifecycle_rules()

    assert rules["areas"][artefacts.QUARANTINE]["expire_after_days"] == artefacts.QUARANTINE_RETENTION_DAYS
    assert rules["areas"][artefacts.VAULT]["expire_after_days"] == artefacts.VAULT_RETENTION_DAYS
    assert rules["areas"][artefacts.VAULT]["public"] is False

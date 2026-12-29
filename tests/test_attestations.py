# -*- coding: utf-8 -*-
"""The two attestations: what they cover, what drops them, and what a run proves.

The defects these hold down: a digest over a source nobody can read again, which
certifies itself; and a digest that fires on a reordered JSON object, which
teaches the operator to click through the drop.
"""
import pytest

from engine import attestations as A


class FakeStore:
    """The store contract the app uses: one document, read and written whole."""

    kind = "fake"

    def __init__(self, fail=False):
        self.doc = None
        self.fail = fail

    def load_doc(self):
        if self.fail:
            raise RuntimeError("connection refused")
        return self.doc

    def save_doc(self, doc):
        if self.fail:
            raise RuntimeError("connection refused")
        self.doc = doc


def _material(**over):
    base = A.program_material(
        policy="Automated tooling: a maximum of 20 requests per second.",
        automation={"sentence": "Automated tooling: a maximum of 20 requests per second.",
                    "rate": 20, "header": "X-Intigriti-User: {username}"},
        scope=[{"type": "url", "endpoint": "https://stock.adobe.com"},
               {"type": "domain", "endpoint": "adobe.com"}])
    base.update(over)
    return base


def _operator_attested(store, material=None):
    store_api = A.Attestations(store)
    store_api.record(operator="nour-phone", layer=A.PLATFORM,
                     answers={"directly_discovered": True}, material=A.code_material())
    store_api.record(operator="nour-phone", layer=A.PROGRAM, program="adobepublic",
                     answers={"directly_discovered": True},
                     material=material or _material())
    return store_api


def test_a_reordered_object_is_the_same_fact():
    left = {"a": 1, "b": [2, 3], "c": "x"}
    right = {"c": "x", "b": [2, 3], "a": 1}
    assert A.digest_of(left) == A.digest_of(right)


def test_whitespace_and_line_endings_are_not_a_policy_change():
    one = A.program_material(policy="line one\r\nline two\n", automation={}, scope=[])
    two = A.program_material(policy="line one\nline two", automation={}, scope=[])
    assert A.digest_of(one) == A.digest_of(two)


def test_a_field_the_platform_adds_is_not_a_change():
    plain = A.program_material(policy="p", automation={"rate": 20}, scope=[
        {"type": "url", "endpoint": "https://a.example"}])
    noisy = A.program_material(policy="p", automation={"rate": 20, "brand_new_field": "x"},
                               scope=[{"type": "url", "endpoint": "https://a.example",
                                       "new_field": "y"}])
    assert A.digest_of(plain) == A.digest_of(noisy)


def test_an_empty_scope_is_the_same_fact_as_no_scope():
    empty = A.program_material(policy="p", automation={}, scope=[])
    none = A.program_material(policy="p", automation={}, scope=None)
    assert A.digest_of(empty) == A.digest_of(none)
    assert empty["scope"] == []


def test_a_run_with_no_platform_attestation_is_refused():
    api = A.Attestations(FakeStore())
    result = api.check(operator="nour-phone", program="adobepublic",
                       program_material_current=_material())
    assert result["status"] == A.MISSING
    assert result["layer"] == A.PLATFORM


def test_a_changed_code_of_conduct_drops_the_platform_attestation():
    store = FakeStore()
    api = A.Attestations(store)
    older = A.code_material()
    older["bullets"][0]["text"] = "an older wording of the same rule"
    api.record(operator="nour-phone", layer=A.PLATFORM, answers={}, material=older)
    result = api.check(operator="nour-phone", program="adobepublic",
                       program_material_current=_material())
    assert result["status"] == A.CHANGED
    assert result["layer"] == A.PLATFORM
    assert "code of conduct" in result["sentence"].lower()


def test_a_changed_scope_drops_only_that_program_and_names_the_part():
    store = FakeStore()
    api = _operator_attested(store)
    moved = _material(scope=[{"type": "url", "endpoint": "https://stock.adobe.com"}])
    result = api.check(operator="nour-phone", program="adobepublic",
                       program_material_current=moved)
    assert result["status"] == A.CHANGED
    assert result["changed"] == ["scope"]
    assert "scope" in result["sentence"]


def test_a_changed_policy_and_automation_are_named_together():
    store = FakeStore()
    api = _operator_attested(store)
    moved = _material(policy="a different policy",
                      automation={"sentence": "automation is now forbidden", "rate": 1})
    result = api.check(operator="nour-phone", program="adobepublic",
                       program_material_current=moved)
    assert result["changed"] == ["policy", "automation"]


def test_a_valid_attestation_carries_the_material_it_was_taken_over():
    store = FakeStore()
    api = _operator_attested(store)
    result = api.check(operator="nour-phone", program="adobepublic",
                       program_material_current=_material())
    assert result["status"] == A.VALID
    # The digest can be recomputed from the record alone, with no API in reach.
    stored = A._material_of(result["program"])
    assert A.digest_of(stored) == result["program"]["version"]


def test_a_store_that_is_down_refuses_rather_than_allowing():
    api = A.Attestations(FakeStore(fail=True))
    with pytest.raises(A.StoreUnavailable):
        api.check(operator="nour-phone", program="adobepublic",
                  program_material_current=_material())
    with pytest.raises(A.StoreUnavailable):
        api.record(operator="nour-phone", layer=A.PLATFORM, answers={},
                   material=A.code_material())


def test_a_run_without_an_attestation_is_refused_through_the_route(client, auth, monkeypatch):
    """The gate is wired, not just present: the real route refuses and says which
    layer is missing. An attestation that exists only in a module is a module."""
    import test_intigriti_scan as scan

    from engine import attestations as A

    scan.stub_intigriti(monkeypatch)
    scan.stub_chain(monkeypatch)
    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)

    response = client.post("/api/recon", json=scan.recon_body(),
                           headers=dict(auth, **scan.INTIGRITI))

    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "attestation_required"
    assert error["detail"]["layer"] == A.PLATFORM
    assert error["detail"]["reason"] == "platform_not_attested"


def test_a_store_that_is_down_refuses_the_run_through_the_route(client, auth, monkeypatch):
    """A store that cannot be read is its own refusal, said plainly - never a run
    that proceeds because the gate could not be checked."""
    import test_intigriti_scan as scan

    from engine import attestations as A

    scan.stub_intigriti(monkeypatch)
    scan.stub_chain(monkeypatch)
    monkeypatch.setattr(A, "store_from_env", lambda: FakeStore(fail=True))

    response = client.post("/api/recon", json=scan.recon_body(),
                           headers=dict(auth, **scan.INTIGRITI))

    assert response.status_code == 503, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "attestation_store_unavailable"


def _seed(store, record, client, username="nour", operator=None):
    """Record both layers for the operator the tests authenticate as."""
    from app import _intigriti_attestation_material
    from engine import intigriti_profile

    operator = operator or _operator_label(client)
    api = A.Attestations(store)
    api.record(operator=operator, layer=A.PLATFORM, answers={"directly_discovered": True},
               material=A.code_material())
    profile = intigriti_profile.build_profile(record, username=username)
    api.record(operator=operator, layer=A.PROGRAM, program=record.handle,
               answers={"directly_discovered": True},
               material=_intigriti_attestation_material(profile, record))
    return api


def _operator_label(client):
    """The label the app itself resolves for the key the tests present."""
    import app as app_module
    from conftest import TEST_KEY

    store = client.application.config.get("ARSENAL_KEY_STORE") or app_module.KEYS
    label = store.lookup(TEST_KEY)
    assert label, "the test key is not in the app's key store"
    return label


def test_an_attested_run_goes_through_and_a_changed_policy_names_policy(
        client, auth, monkeypatch, capsys):
    import test_intigriti_scan as scan

    record = scan.stub_intigriti(monkeypatch)
    scan.stub_chain(monkeypatch)
    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)
    _seed(store, record, client)

    ok = client.post("/api/recon", json=scan.recon_body(),
                     headers=dict(auth, **scan.INTIGRITI))
    with capsys.disabled():
        print("\nATTESTED RUN:", ok.status_code)
    assert ok.status_code == 200, ok.get_data(as_text=True)

    changed = scan.program(description=scan.POLICY + " Please read the FAQ first.")
    scan.stub_intigriti(monkeypatch, record=changed)
    scan.intigriti_api.CACHE.clear()
    stopped = client.post("/api/recon", json=scan.recon_body(),
                          headers=dict(auth, **scan.INTIGRITI))
    error = stopped.get_json()["error"]
    with capsys.disabled():
        print("POLICY CHANGED:", stopped.status_code, error["code"],
              error["detail"]["changed"], "|", error["message"])
    assert stopped.status_code == 403
    assert error["code"] == "attestation_required"
    assert error["detail"]["changed"] == ["policy"]
    assert "policy" in error["message"]


def test_a_changed_scope_names_scope(client, auth, monkeypatch, capsys):
    import test_intigriti_scan as scan

    record = scan.stub_intigriti(monkeypatch)
    scan.stub_chain(monkeypatch)
    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)
    _seed(store, record, client)

    import dataclasses

    base = scan.program()
    wider = dataclasses.replace(base, domains=tuple(list(base.domains) + [
        scan.intigriti_api.Domain(identifier="also.example", type_name="url")]))
    scan.stub_intigriti(monkeypatch, record=wider)
    scan.intigriti_api.CACHE.clear()

    stopped = client.post("/api/recon", json=scan.recon_body(),
                          headers=dict(auth, **scan.INTIGRITI))
    error = stopped.get_json()["error"]
    with capsys.disabled():
        print("SCOPE CHANGED:", stopped.status_code, error["code"],
              error["detail"]["changed"], "|", error["message"])
    assert stopped.status_code == 403
    assert error["detail"]["changed"] == ["scope"]
    assert "scope" in error["message"]


# --------------------------------------- what the owner of a key may read back
def test_the_answer_is_three_facts_and_no_more():
    """The contract is three facts. A fourth field is a defect, not a feature:
    the owner asking whether their run went through is not a window into who
    attested, what the run found or which targets it touched."""
    store = FakeStore()
    api = _operator_attested(store)
    answer = api.standing(operator="nour-phone", program="adobepublic")
    assert set(answer) == {"ran", "version", "since"}
    assert answer["ran"] is False
    assert answer["version"] == A.digest_of(_material())
    assert answer["since"]


def test_a_run_stamps_the_attestation_it_stood_on():
    store = FakeStore()
    api = _operator_attested(store)
    stamp = api.mark_run(operator="nour-phone", program="adobepublic")
    assert stamp
    answer = api.standing(operator="nour-phone", program="adobepublic")
    assert answer["ran"] is True
    assert set(answer) == {"ran", "version", "since"}
    # The stamp is a fact about a run, not a second record: the material the
    # digest was taken over is still there to be recomputed offline.
    record = api.get(operator="nour-phone", layer=A.PROGRAM, program="adobepublic")
    assert record["material_zlib_b64"]


def test_a_stamp_never_brings_an_attestation_into_being():
    """A run that passed near a program must not make that program look attested."""
    store = FakeStore()
    api = A.Attestations(store)
    assert api.mark_run(operator="nour-phone", program="never-attested") is None
    assert api.get(operator="nour-phone", layer=A.PROGRAM, program="never-attested") is None
    assert api.standing(operator="nour-phone", program="never-attested") == {
        "ran": False, "version": None, "since": None}


def test_a_new_version_does_not_inherit_the_stamp():
    """A new attestation has not been run on: carrying the old stamp forward would
    tell the operator a run had used what they had just attested to."""
    store = FakeStore()
    api = _operator_attested(store)
    api.mark_run(operator="nour-phone", program="adobepublic")
    assert api.standing(operator="nour-phone", program="adobepublic")["ran"] is True

    api.record(operator="nour-phone", layer=A.PROGRAM, program="adobepublic",
               answers={"directly_discovered": True},
               material=_material(policy="A different policy entirely."))
    answer = api.standing(operator="nour-phone", program="adobepublic")
    assert answer["ran"] is False
    assert answer["version"] == A.digest_of(_material(policy="A different policy entirely."))


def test_another_operator_s_attestation_is_not_read():
    """Two keys, one program: the question is scoped to the label that asks it."""
    store = FakeStore()
    api = _operator_attested(store)
    api.mark_run(operator="nour-phone", program="adobepublic")
    assert api.standing(operator="someone-else", program="adobepublic") == {
        "ran": False, "version": None, "since": None}


def _seed_for(client, store, program="adobepublic", operator=None):
    """Both layers for the operator the tests authenticate as, for one program."""
    operator = operator or _operator_label(client)
    api = A.Attestations(store)
    api.record(operator=operator, layer=A.PLATFORM, answers={"directly_discovered": True},
               material=A.code_material())
    api.record(operator=operator, layer=A.PROGRAM, program=program,
               answers={"directly_discovered": True}, material=_material())
    return api


def test_the_query_answers_for_the_key_s_own_program(client, auth, monkeypatch):
    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)
    api = _seed_for(client, store)

    response = client.get("/api/intigriti/attestation", query_string={"program": "adobepublic"},
                          headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert set(result) == {"ran", "version", "since"}
    assert result["ran"] is False
    assert result["version"] == A.digest_of(_material())
    made = api.get(operator=_operator_label(client), layer=A.PROGRAM,
                   program="adobepublic")["made_at"]
    assert result["since"] == made


def test_a_key_never_answers_for_another_key_s_label(client, auth, monkeypatch):
    """Another label's attested and already-run program is invisible from here:
    there is no parameter for the operator, so there is no way to ask."""
    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)
    other = A.Attestations(store)
    other.record(operator="someone-else", layer=A.PLATFORM,
                 answers={"directly_discovered": True}, material=A.code_material())
    other.record(operator="someone-else", layer=A.PROGRAM, program="adobepublic",
                 answers={"directly_discovered": True}, material=_material())
    other.mark_run(operator="someone-else", program="adobepublic")

    response = client.get("/api/intigriti/attestation", query_string={"program": "adobepublic"},
                          headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["result"] == {"ran": False, "version": None, "since": None}


def test_every_query_leaves_one_usage_entry(client, auth, monkeypatch):
    """The query itself is the record: who asked, about which program, and when.
    It is not a run and does not pretend to be one."""
    from engine import usage

    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)
    _seed_for(client, store)

    client.get("/api/intigriti/attestation", query_string={"program": "adobepublic"},
               headers=auth)
    rows = usage.Usage().entries()
    assert len(rows) == 1
    entry = rows[0]
    assert entry["kind"] == "query"
    assert entry["label"] == _operator_label(client)
    assert entry["target"] == "adobepublic"
    assert entry["outcome"] == "attested_not_run"
    assert entry["route"] == "api_intigriti_attestation_standing"


def test_a_query_with_no_program_is_refused_and_logged(client, auth, monkeypatch):
    from engine import usage

    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)
    response = client.get("/api/intigriti/attestation", headers=auth)
    assert response.status_code == 400, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "invalid_request"
    # A refused question is still a thing the key did.
    assert [row["kind"] for row in usage.Usage().entries()] == ["refused"]


def test_a_run_that_went_through_is_what_the_owner_s_own_query_reports(
        client, auth, monkeypatch):
    """The wiring, not the module: the program string the gate reads and the
    program string the record is keyed by are the same string, so a run that
    went through is what the owner's own query then says."""
    import test_intigriti_scan as scan

    record = scan.stub_intigriti(monkeypatch)
    scan.stub_chain(monkeypatch)
    store = FakeStore()
    monkeypatch.setattr(A, "store_from_env", lambda: store)
    _seed(store, record, client)
    # The program cache outlives a test that widened a program's scope, so this
    # test reads the program it stubbed rather than the last one's.
    scan.intigriti_api.CACHE.clear()

    ok = client.post("/api/recon", json=scan.recon_body(),
                     headers=dict(auth, **scan.INTIGRITI))
    assert ok.status_code == 200, ok.get_data(as_text=True)

    result = client.get("/api/intigriti/attestation",
                        query_string={"program": record.handle},
                        headers=auth).get_json()["result"]
    assert result["ran"] is True
    assert result["version"]
    assert result["since"]

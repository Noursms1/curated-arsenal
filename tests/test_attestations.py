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

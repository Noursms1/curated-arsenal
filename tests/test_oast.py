# -*- coding: utf-8 -*-
"""The callback host: the shape of it, where it is kept, and what it decrypts."""
from __future__ import annotations

import base64
import json

import pytest

from engine import oast


class _Store:
    kind = "memory"

    def __init__(self):
        self.doc = None
        self.path = ":memory:"

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


def _book():
    return oast._Book(store=_Store())


def _session(**over):
    session = {
        "server": "https://oast.pro",
        "domain": "oast.pro",
        "correlation_id": "a" * 20,
        "secret_key": "b" * 20,
        "private_key": "not a real key",
        "sealed": False,
    }
    session.update(over)
    return session


# ------------------------------------------------------------------ the host
def test_a_host_is_thirty_three_characters_and_starts_with_the_correlation_id(monkeypatch):
    monkeypatch.delenv(oast.DOMAIN_ENV, raising=False)
    host = oast.callback_host(_session())
    label, domain = host.split(".", 1)
    assert domain == "oast.pro"
    assert len(label) == oast.LABEL_LENGTH == 33
    assert label.startswith("a" * 20)


def test_two_hosts_for_one_session_differ_after_the_correlation_id(monkeypatch):
    monkeypatch.delenv(oast.DOMAIN_ENV, raising=False)
    first = oast.callback_host(_session())
    second = oast.callback_host(_session())
    assert first[:20] == second[:20]
    assert first[20:] != second[20:]


def test_a_domain_we_own_needs_no_registration(monkeypatch):
    monkeypatch.setenv(oast.DOMAIN_ENV, "oast.example.test")
    monkeypatch.setattr(oast, "load", lambda book=None: None)
    host = oast.callback_host()
    assert host.endswith(".oast.example.test")
    assert len(host.split(".", 1)[0]) == 33
    env = oast.tool_env()
    assert env[oast.TOOL_HOST_ENV].endswith(".oast.example.test")
    assert len(env[oast.TOOL_HOST_ENV].split(".", 1)[0]) == 33
    assert env[oast.TOOL_URL_ENV] == "http://%s/" % env[oast.TOOL_HOST_ENV]


def test_no_session_and_no_domain_means_no_host_at_all(monkeypatch):
    monkeypatch.delenv(oast.DOMAIN_ENV, raising=False)
    monkeypatch.setattr(oast, "load", lambda book=None: None)
    assert oast.callback_host() is None
    assert oast.tool_env() == {}


# ------------------------------------------------------------- registration
def _fake_urlopen(record):
    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"message":"registration successful"}'

    def fake(request, timeout=None):
        record.append(request)
        return Response()

    return fake


def test_a_registration_is_kept_and_its_private_key_is_sealed(monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", base64.urlsafe_b64encode(b"k" * 32).decode())
    monkeypatch.delenv(oast.DOMAIN_ENV, raising=False)
    sent = []
    monkeypatch.setattr(oast.urllib.request, "urlopen", _fake_urlopen(sent))
    book = _book()
    session = oast.register(book=book)

    body = json.loads(sent[0].data.decode())
    assert set(body) == {"public-key", "secret-key", "correlation-id"}
    assert len(body["correlation-id"]) == 20
    assert base64.b64decode(body["public-key"]).startswith(b"-----BEGIN PUBLIC KEY-----")

    kept = book.load()
    assert kept["correlation_id"] == session["correlation_id"]
    assert kept["sealed"] is True
    assert "private_key" not in kept
    assert kept["sealed_private_key"]


def test_without_a_sealing_key_the_key_is_kept_and_says_it_is_not_sealed(monkeypatch):
    monkeypatch.delenv("ARSENAL_SESSION_KEY", raising=False)
    monkeypatch.delenv(oast.DOMAIN_ENV, raising=False)
    monkeypatch.setattr(oast.urllib.request, "urlopen", _fake_urlopen([]))
    book = _book()
    session = oast.register(book=book)
    assert session["sealed"] is False
    assert book.load()["private_key"].startswith("-----BEGIN PRIVATE KEY-----")


# ------------------------------------------------------------- decryption
def test_an_interaction_is_decrypted_with_rsa_and_aes_ctr(monkeypatch):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    aes_key = b"k" * 32
    iv = b"i" * 16
    record = json.dumps({"protocol": "http", "raw-request": "GET /x HTTP/1.1"}).encode()
    ciphertext = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor().update(record)
    payload = base64.b64encode(iv + ciphertext).decode()
    wrapped = base64.b64encode(
        key.public_key().encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
    ).decode()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()

    decoded = oast._decrypt(wrapped, payload, oast._private_key(pem))
    assert decoded["protocol"] == "http"
    assert decoded["raw-request"] == "GET /x HTTP/1.1"


# ------------------------------------------------------------- the tool env
def test_the_runner_hands_the_host_to_the_tool_it_starts(monkeypatch):
    from engine import runner

    monkeypatch.setenv(oast.DOMAIN_ENV, "oast.example.test")
    monkeypatch.setattr(oast, "load", lambda book=None: None)
    env = runner.build_env(runner.work_dir(), oast.tool_env())
    assert env[oast.TOOL_HOST_ENV].endswith(".oast.example.test")
    assert env[oast.TOOL_URL_ENV].startswith("http://")


# ------------------------------------------------- the engine proves it
def _script(tmp_path, body):
    path = tmp_path / "tool.py"
    path.write_text("import json, os, sys\n" + body, encoding="utf-8")
    return str(path)


def test_a_tool_that_reports_a_callback_is_asked_about_it(monkeypatch, tmp_path):
    from engine import oast as oast_module
    from engine import runner

    script = _script(
        tmp_path,
        'print(json.dumps({"status": "ok", "callback": {"host": "abcdefghijklmnopqrstuvwxyz0123456.oast.pro",'
        ' "payloads": ["http://abcdefghijklmnopqrstuvwxyz0123456.oast.pro/x"], "sent": True}}))\n',
    )
    seen = {}

    def fake_poll(session=None, *, attempts=1, delay=0.0):
        seen["attempts"] = attempts
        return [{"protocol": "http", "unique_id": "abcdefghijklmnopqrstuvwxyz0123456",
                 "full_id": "abcdefghijklmnopqrstuvwxyz0123456",
                 "remote_address": "203.0.113.9", "request_line": "GET /x HTTP/1.1", "host": ""}]

    monkeypatch.setattr(oast_module, "poll", fake_poll)
    result = runner.run_tool(script, [])
    block = result["callback"]
    assert block["proven"] is True
    assert block["host"] == "abcdefghijklmnopqrstuvwxyz0123456.oast.pro"
    assert block["interaction"]["remote_address"] == "203.0.113.9"
    assert seen["attempts"] == runner.CALLBACK_POLL_ATTEMPTS


def test_a_tool_that_reports_no_callback_is_never_polled(monkeypatch, tmp_path):
    from engine import oast as oast_module
    from engine import runner

    script = _script(tmp_path, 'print(json.dumps({"status": "ok", "findings": []}))\n')
    called = []
    monkeypatch.setattr(oast_module, "poll", lambda *a, **k: called.append(1) or [])
    result = runner.run_tool(script, [])
    assert "callback" not in result
    assert called == []


def test_a_callback_that_never_came_back_is_unproven_with_a_reason(monkeypatch, tmp_path):
    from engine import oast as oast_module
    from engine import runner

    script = _script(
        tmp_path,
        'print(json.dumps({"callback": {"host": "abcdefghijklmnopqrstuvwxyz0123456.oast.pro",'
        ' "payloads": [], "sent": True}}))\n',
    )
    monkeypatch.setattr(oast_module, "poll", lambda *a, **k: [])
    block = runner.run_tool(script, [])["callback"]
    assert block["proven"] is False
    assert block["reason"] == "nothing_came_back"
    assert block["interactions"] == []


def test_a_callback_service_that_cannot_be_asked_is_not_a_clean_negative(monkeypatch, tmp_path):
    from engine import oast as oast_module
    from engine import runner

    script = _script(
        tmp_path,
        'print(json.dumps({"callback": {"host": "abcdefghijklmnopqrstuvwxyz0123456.oast.pro",'
        ' "payloads": [], "sent": True}}))\n',
    )

    def boom(*args, **kwargs):
        raise oast_module.OastError("the callback service could not be reached")

    monkeypatch.setattr(oast_module, "poll", boom)
    block = runner.run_tool(script, [])["callback"]
    assert block["proven"] is False
    assert block["reason"] == "callback_service_unavailable"
    assert "could not be reached" in block["message"]


def test_an_interaction_for_another_host_does_not_prove_this_one(monkeypatch, tmp_path):
    from engine import oast as oast_module
    from engine import runner

    script = _script(
        tmp_path,
        'print(json.dumps({"callback": {"host": "abcdefghijklmnopqrstuvwxyz0123456.oast.pro",'
        ' "payloads": [], "sent": True}}))\n',
    )
    monkeypatch.setattr(
        oast_module,
        "poll",
        lambda *a, **k: [{"protocol": "http", "unique_id": "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
                          "full_id": "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "host": ""}],
    )
    block = runner.run_tool(script, [])["callback"]
    assert block["proven"] is False
    assert block["reason"] == "no_interaction"


def test_a_proven_callback_is_evidence_on_the_finding_that_used_the_host():
    import app as app_module

    host = "abcdefghijklmnopqrstuvwxyz0123456.oast.pro"
    findings = [
        {"title": "Blind SSRF", "evidence": [{"kind": "request", "label": "GET /fetch?url=", "excerpt": host}]},
        {"title": "Missing CSP", "evidence": []},
    ]
    upgraded = app_module._with_callback_evidence(
        findings,
        {"host": host, "payloads": [], "proven": True,
         "interaction": {"protocol": "http", "remote_address": "203.0.113.9",
                         "request_line": "GET /x HTTP/1.1"}},
    )
    assert upgraded[0]["confidence"] == "certain"
    assert upgraded[0]["evidence"][-1]["kind"] == "callback"
    assert host in upgraded[0]["evidence"][-1]["excerpt"]
    assert upgraded[1]["evidence"] == []
    assert upgraded[1].get("confidence") != "certain"


# ------------------------------------------------- what a proof becomes
def test_a_proven_callback_becomes_one_finding_of_the_kind_the_tool_named():
    from engine import findings as findings_model

    finding = findings_model.from_callback(
        {"host": "abcdefghijklmnopqrstuvwxyz0123456.oast.pro",
         "payloads": ["http://abcdefghijklmnopqrstuvwxyz0123456.oast.pro/"],
         "sent": True, "proven": True, "kind": "blind_ssrf",
         "interaction": {"protocol": "http", "remote_address": "203.0.113.9",
                         "request_line": "GET / HTTP/1.1"}},
        {"id": "ssrf_v7", "version": "1.0.0"},
        "example.test",
    )
    assert finding["kind"] == "blind_ssrf"
    assert finding["severity"] == "high"
    assert finding["confidence"] == "certain"
    kinds = [item["kind"] for item in finding["evidence"]]
    assert "callback" in kinds and "payload" in kinds


def test_an_unknown_kind_is_a_generic_callback_and_never_an_ssrf():
    from engine import findings as findings_model

    finding = findings_model.from_callback(
        {"host": "h.oast.pro", "payloads": [], "proven": True, "kind": "blind_xss_when_it_lands",
         "interaction": {"protocol": "dns", "remote_address": "203.0.113.9", "request_line": ""}},
        {"id": "xss_reflected", "version": "1.0.0"},
        "example.test",
    )
    assert finding["kind"] == "blind_callback"
    assert finding["severity"] == "medium"


def test_a_callback_that_never_came_back_is_not_a_finding():
    from engine import findings as findings_model

    assert findings_model.from_callback(
        {"host": "h.oast.pro", "payloads": ["x"], "sent": True, "proven": False,
         "reason": "nothing_came_back", "interactions": []},
        {"id": "ssrf_v7", "version": "1.0.0"},
        "example.test",
    ) is None


def test_the_two_sentences_never_read_the_same():
    import app as app_module

    never = app_module._callback_sentence({"host": "h.oast.pro", "reason": "nothing_came_back"})
    unavailable = app_module._callback_sentence(
        {"host": "h.oast.pro", "reason": "callback_service_unavailable", "message": "unreachable"}
    )
    other = app_module._callback_sentence({"host": "h.oast.pro", "reason": "no_interaction"})
    assert "never came back" in never and "not the same as no weakness" in never
    assert "could not be asked" in unavailable and "unproven, not clean" in unavailable
    assert "another host" in other
    assert len({never, unavailable, other}) == 3


def test_one_callback_is_one_finding_even_when_the_tool_reports_it_too(monkeypatch, tmp_path):
    from engine import oast as oast_module
    from engine import runner
    import app as app_module

    host = "abcdefghijklmnopqrstuvwxyz0123456.oast.pro"
    script = _script(
        tmp_path,
        'print(json.dumps({"status": "ok", "callback": {"host": "%s", "payloads": ["p"], '
        '"sent": True, "kind": "blind_ssrf"}, "findings": [{"title": "Blind SSRF", '
        '"severity": "high", "kind": "blind_ssrf", "evidence": [{"kind": "request", '
        '"label": "GET", "excerpt": "%s"}]}]}))\n' % (host, host),
    )
    monkeypatch.setattr(
        oast_module, "poll",
        lambda *a, **k: [{"protocol": "http", "unique_id": "abcdefghijklmnopqrstuvwxyz0123456",
                          "full_id": "abcdefghijklmnopqrstuvwxyz0123456", "host": ""}],
    )
    result = runner.run_tool(script, [])
    with app_module.app.app_context():
        payload = app_module._tool_payload({"id": "ssrf_v7"}, result, target="example.test")
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["kind"] == "finding"
    assert payload["findings"][0]["finding_kind"] == "blind_ssrf"
    assert any(item["kind"] == "callback" for item in payload["findings"][0]["evidence"])

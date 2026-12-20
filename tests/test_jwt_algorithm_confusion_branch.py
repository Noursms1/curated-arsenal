# -*- coding: utf-8 -*-
"""The HS256-with-public-key branch could never succeed: public_bytes was given a decoder.

It raised TypeError on every token, and a bare `except Exception: pass` turned that
into "No algorithm confusion detected" - a negative produced by a defect.
"""
import importlib.util
import os
import sys

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SCRIPT = os.path.join(ROOT, "data", "scripts", "jwt_tester.py")


def _load():
    spec = importlib.util.spec_from_file_location("jwt_tester_mod", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _b64(raw):
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _hs256_with_secret(payload, secret):
    import hashlib
    import hmac
    import json as _json
    header = _b64(_json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(_json.dumps(payload).encode())
    signing_input = ("%s.%s" % (header, body)).encode("ascii")
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return "%s.%s.%s" % (header, body, _b64(signature))


class _Key:
    def __init__(self, public_key):
        self.key = public_key


class _JwkClient:
    def __init__(self, public_key):
        self._key = public_key

    def get_signing_key_from_jwt(self, token):
        return _Key(self._key)


def test_a_token_declaring_hs256_and_signed_with_the_public_key_is_reported():
    module = _load()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    # The attacker's move: sign HS256 with the published key material. PyJWT
    # refuses to sign this, so the token is built by hand - which is exactly what
    # an attacker does.
    token = _hs256_with_secret({"sub": "arsenal-test"}, pem)

    module.PyJWKClient = lambda url: _JwkClient(public_key)
    result = module.algorithm_confusion_check(token, "https://issuer.example/jwks.json")

    # Either it detects the confusion, or it says plainly that the installed
    # library refuses the key. What it must never do is call this clean.
    assert result.get("skipped") or result["success"] is True, result
    assert "No algorithm confusion detected" not in result["details"], result["details"]


def test_a_token_that_simply_does_not_verify_is_still_a_negative():
    module = _load()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    token = jwt.encode({"sub": "arsenal-test"}, "an-unrelated-secret", algorithm="HS256")

    module.PyJWKClient = lambda url: _JwkClient(public_key)
    result = module.algorithm_confusion_check(token, "https://issuer.example/jwks.json")

    assert result["success"] is False, result
    # A library refusal is not a clean target.
    assert result.get("skipped") or "No algorithm confusion detected" in result["details"], result

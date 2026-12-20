# -*- coding: utf-8 -*-
"""The OAuth tool's argument contract: the caller must pass -e, and says so when it does not."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import pipeline  # noqa: E402

TOOL = "oauth_2_0_misconfig_tester_redirect_uri"
SCRIPT = os.path.join(ROOT, "data", "scripts", TOOL + ".py")


def test_a_positional_url_fails_loudly_instead_of_exiting_quietly():
    done = subprocess.run([sys.executable, SCRIPT, "https://issuer.example/authorize"],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode != 0
    assert done.returncode == 2, done.returncode
    # Loud means: a non-zero exit and the offending value named in the message.
    assert "issuer.example/authorize" in (done.stderr or ""), done.stderr
    assert "error:" in (done.stderr or ""), done.stderr


def test_the_endpoint_flag_alone_is_enough_to_run():
    done = subprocess.run([sys.executable, SCRIPT, "-e", "http://127.0.0.1:9/authorize"],
                          capture_output=True, text=True, timeout=90)
    assert done.returncode == 0, done.stderr[-400:]
    body = json.loads(done.stdout)
    assert isinstance(body, dict)
    assumed = ((body.get("results") or {}).get("assumed_inputs")) or []
    assert any("client_id=" in item for item in assumed), assumed
    assert any("redirect_uri=" in item for item in assumed), assumed


def test_the_pipeline_builds_the_endpoint_as_a_flag_not_a_positional():
    built = pipeline.build_argv(TOOL, "https://issuer.example/authorize")
    argv = built.get("argv") or []
    assert built.get("missing") is None, built.get("missing")
    assert argv[:2] == ["--endpoint", "https://issuer.example/authorize"], argv


def test_the_redirect_uri_finding_carries_the_request_and_the_status_that_accepted_it():
    from engine import controls  # noqa: E402

    url = controls.url_for(TOOL)
    assert url, "the OAuth control did not start"
    done = subprocess.run([sys.executable, SCRIPT, "-e", url],
                          capture_output=True, text=True, timeout=90)
    body = json.loads(done.stdout)
    findings = body.get("findings") or []
    assert findings, "the control accepts an unregistered redirect_uri"
    evidence = findings[0].get("evidence") or []
    kinds = [e.get("kind") for e in evidence]
    assert "request" in kinds and "response" in kinds, kinds
    request = next(e for e in evidence if e.get("kind") == "request")["excerpt"]
    response = next(e for e in evidence if e.get("kind") == "response")["excerpt"]
    assert request.startswith("GET http://"), request
    assert "evil.example.com" in request, request
    assert response.startswith("HTTP 302"), response
    assert "evil.example.com" in response, response

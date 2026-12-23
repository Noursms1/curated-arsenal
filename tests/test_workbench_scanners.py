# -*- coding: utf-8 -*-
"""The workbench scanners send the credential the scan needs.

The panel built its own request headers and sent only the Arsenal key, so a run
under a program whose policy he had just read was refused with
`hackerone_credentials_required`, "no HackerOne credentials were sent", while the
credential sat in the same tab. The server had nothing to read: the pair travels
in request headers and nowhere else.

Two things are pinned here. The panel's request carries the pair, built from the
one store the programs panel writes to, so the two halves cannot drift apart
again. And a named program is asked for strictly, which is a different branch on
the server: without the strict flag the same request can be answered from a
caller's declaration, and that is not the check the panel claims to run.

The API tests use the two reason strings as the evidence: "not sent" is the
branch that runs when no credential arrived, "rejected" is the branch that only
runs when one did and HackerOne refused it. The difference between them is the
proof the credential left the browser.
"""
from __future__ import annotations

import os
import re

from conftest import patch_recon_run, recon_report

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

H1 = {"X-HackerOne-Username": "nsmso1", "X-HackerOne-Token": "not-a-real-token-value"}
PROGRAM = "automattic"
TARGET = "api.tumblr.test"


def _read(*parts):
    with open(os.path.join(BASE_DIR, *parts), encoding="utf-8") as handle:
        return handle.read()


def _panel_post():
    """The body of the workbench scanners' post(), the one place it builds a request."""
    page = _read("templates", "workbench.html")
    start = page.index("var post = async function (path, label) {")
    end = page.index("document.getElementById('wb-recon')", start)
    return page[start:end]


# ------------------------------------------------------------------ the panel
def test_the_scanners_panel_sends_the_pair_from_the_one_store():
    post = _panel_post()
    assert "arsenal.hackeroneHeaders()" in post, (
        "the scanners panel must take the HackerOne headers from arsenal-client, "
        "the same store the programs panel writes"
    )
    # The header names live in arsenal-client and nowhere else: a second copy in
    # the template is how one of them stops being sent.
    assert "X-HackerOne-Username" not in post
    assert "X-HackerOne-Token" not in post
    assert "X-Arsenal-Key" in post, "the Arsenal key still travels with the scan"


def test_the_scanners_panel_asks_for_a_named_program_strictly():
    post = _panel_post()
    guard = post.index("if (program) {")
    flag = post.index("body.scope_mode = 'program'")
    assert guard < flag, "the flag is set inside the guard, not on every request"
    # Nothing is set when the field is empty: an unnamed program is not a
    # program the server can check strictly, and the route asks for one anyway.
    assert post.index("var body = { target: target, program: program };") < guard


def test_the_panel_does_not_offer_a_switch_it_cannot_honour():
    """The attested switch is a real choice only where no program is named.

    The workbench scanners always name a program and a named program is strict,
    so the server would refuse an attested run from this panel every time. A
    visible control that can never apply is worse than one that is not shown.
    """
    page = _read("templates", "workbench.html")
    assert "arsenal.renderSettings('h1-settings', { attested: false })" in page
    client_js = _read("static", "js", "arsenal-client.js")
    assert "options.attested !== false" in client_js
    # The label is behind that flag, not left in the markup unconditionally.
    assert re.search(
        r"\(offerAttested\s*\n?\s*\? '<label class=\"h1-filter\"><input type=\"checkbox\" id=\"h1-allow-attested\"",
        client_js,
    )


def test_the_headers_helper_is_exported_once_and_used_by_the_shared_path():
    client_js = _read("static", "js", "arsenal-client.js")
    assert "hackeroneHeaders: hackeroneHeaders," in client_js
    # The tool pages' shared path builds the same headers through the helper, so
    # the panel and the tool pages cannot send different ones.
    assert "Object.assign(headers, hackeroneHeaders());" in client_js


# ------------------------------------------------------------------ the server
def _recon(client, headers, program=PROGRAM, target=TARGET, **body):
    payload = {"target": target, "program": program}
    payload.update(body)
    return client.post("/api/workflow/recon", json=payload, headers=headers)


def test_without_credentials_the_run_is_refused_as_not_sent(client, auth):
    """The before: no credential arrived, so the server says so."""
    response = _recon(client, auth)
    assert response.status_code == 403
    error = response.get_json()["error"]
    assert error["code"] == "scope_denied"
    assert error["detail"]["reason"] == "hackerone_credentials_required"


def test_a_refused_credential_is_reported_as_rejected_not_as_missing(client, auth, monkeypatch):
    """The after: the same run with the pair sent reaches HackerOne and is refused.

    `hackerone_credentials_rejected` is a branch that cannot be reached unless a
    credential arrived: it is the mapping of HackerOne's own 401. That change of
    reason, from "not sent" to "rejected", is the proof the pair left the browser.
    """
    from engine import hackerone_api

    def refuse(program, username, token, **kwargs):
        assert username == H1["X-HackerOne-Username"]
        assert token == H1["X-HackerOne-Token"]
        raise hackerone_api.HackerOneCredentialsRejected(
            "HackerOne rejected the API credentials."
        )

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", refuse)

    response = _recon(client, dict(auth, **H1))
    # 502 is the app's own mapping for "the platform refused the credential",
    # the same one the programs route uses. The reason is what changed.
    assert response.status_code == 502
    error = response.get_json()["error"]
    assert error["code"] == "upstream_unavailable"
    assert error["detail"]["reason"] == "hackerone_credentials_rejected"
    assert H1["X-HackerOne-Token"] not in response.get_data(as_text=True)


def test_a_sent_credential_reaches_the_live_scope_and_is_recorded_verified(
    client, auth, monkeypatch
):
    """With the pair, the live scope answers and the run is verified by HackerOne."""
    from engine import hackerone_api
    from engine.scope import Asset

    seen = []

    def scope_for(program, username, token, **kwargs):
        seen.append((program, username))
        return hackerone_api.ProgramScope(
            program=program,
            assets=[Asset("exact", TARGET)],
            policy="Automated scanning of the in-scope assets is permitted.",
            fetched_at="2026-12-23T00:00:00.000Z",
        )

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", scope_for)
    patch_recon_run(monkeypatch, recon_report(target=TARGET, apex=TARGET))

    response = _recon(client, dict(auth, **H1), scope_mode="program")
    assert response.status_code == 200, response.get_data(as_text=True)
    assert seen and seen[0][0] == PROGRAM
    authorization = response.get_json()["authorization"]
    assert authorization["verification"] == "verified_hackerone"
    assert authorization["scope_entry"] == TARGET
    assert authorization["attested_by"] is None
    assert authorization["scope_mode"] == "program"


def test_a_named_program_is_a_different_branch_from_the_loose_one(client, auth):
    """`scope_mode: program` refuses instead of falling back to a declaration.

    The panel sends this flag whenever it has a handle, so the same request that
    was answered from the stored-file or attested path is now answered by the
    program or not at all.
    """
    response = _recon(client, auth, scope_mode="program")
    # A request that named a program and cannot check it is a bad request, not a
    # refusal of the target: the caller has to fix the request, not the target.
    assert response.status_code == 400
    error = response.get_json()["error"]
    assert error["detail"]["reason"] == "program_scope_required"


def test_an_empty_program_field_still_asks_for_a_program(client, auth):
    """Unchanged: a scan with no program is a bad request, not a looser check."""
    response = _recon(client, auth, program="")
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "program_required"

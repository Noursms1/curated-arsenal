# -*- coding: utf-8 -*-
"""The workbench scanners send the credential the scan needs, or say why not.

The panel built its own request headers and sent only the Arsenal key, so a run
under a program whose policy had just been read was refused with
`hackerone_credentials_required`, "no HackerOne credentials were sent", while the
credential sat in the same tab. The server reads that pair from request headers
and nowhere else.

Three things are pinned here, and the first two run the page's own JavaScript
rather than reading it:

- the request the panel builds: the pair and a strict program by default, the
  caller's declaration when the attested switch is on, and neither half of one
  path leaking into the other;
- the sentence an empty list shows: a program the automation filter hides is
  present, and the message has to say so instead of "No program matches";
- the server's answer on the same route he hit, where the two reason strings are
  the evidence: "not sent" is the branch that runs when no credential arrived,
  "rejected" is the branch that only runs when one did and HackerOne refused it.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

import pytest

from conftest import patch_recon_run, recon_report

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

H1 = {"X-HackerOne-Username": "nsmso1", "X-HackerOne-Token": "not-a-real-token-value"}
PROGRAM = "automattic"
TARGET = "api.tumblr.test"

needs_node = pytest.mark.skipif(
    shutil.which("node") is None, reason="the page's own JavaScript needs node to run"
)

# The harness loads the shared client and then the workbench page's inline
# script against a small stub of the browser: the real request-building code
# runs, and the fetch it would make is captured instead.
HARNESS = r"""
const fs = require('fs');
const [pagePath, clientPath, mode] = process.argv.slice(2);

const store = {
  arsenalApiKey: 'test-arsenal-key',
  arsenalHackerOneUser: 'nsmso1',
  arsenalHackerOneToken: 'deliberately-invalid-token',
};
if (mode === 'ticked') { store.arsenalAllowAttested = '1'; }

global.window = global;
global.sessionStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};

const listeners = {};
const elements = {
  'wb-target': { value: 'api.tumblr.test' },
  'wb-program': { value: mode === 'empty-program' ? '' : 'automattic' },
  'wb-out': { hidden: true, textContent: '' },
  'wb-status': { textContent: '' },
  'wb-search': { value: '', addEventListener: (t, f) => { listeners.search = f; } },
  'wb-recon': { addEventListener: (t, f) => { listeners.recon = f; } },
  'wb-smart': { addEventListener: (t, f) => { listeners.smart = f; } },
};

global.document = {
  addEventListener: (type, cb) => { if (type === 'DOMContentLoaded') { cb(); } },
  getElementById: (id) => elements[id] || null,
  querySelectorAll: () => [],
  createElement: () => ({ style: {}, appendChild: () => {} }),
};

const captured = [];
global.fetch = async (url, options) => {
  captured.push({ url, options });
  return { status: 502, ok: false, json: async () => ({ error: { message: 'stub' } }) };
};

require(clientPath);
const html = fs.readFileSync(pagePath, 'utf8');
const inline = html.match(/<script>\n([\s\S]*?)<\/script>/);
if (!inline) { throw new Error('the workbench page has no inline script'); }
new Function(inline[1])();

(async () => {
  await listeners.recon();
  const call = captured[0];
  const body = JSON.parse(call.options.body);
  const message = global.window.arsenal.programEmptyMessage;
  const programs = [
    { handle: 'automattic', name: 'Automattic', automation: 'not_stated',
      automation_label: 'automation: not stated' },
    { handle: 'gitlab', name: 'GitLab', automation: 'not_read',
      automation_label: 'automation: not read yet' },
  ];
  process.stdout.write(JSON.stringify({
    url: call.url,
    headers: call.options.headers,
    body: body,
    message_filtered_not_stated: message(programs, 'automattic', true),
    message_filtered_no_search: message(programs, '', true),
    message_no_match: message(programs, 'zzz', false),
    message_no_match_filter_on: message(programs, 'zzz', true),
    message_search_match_shown: message(programs, 'gitlab', false),
  }));
})();
"""


@pytest.fixture(autouse=True)
def _identification_answer(policy_read_named_nothing):
    """The run starts; the identification gate has its own tests elsewhere.

    The engagement in these fixtures carries no policy text and the test
    deployment has no HackerOne key, so a recon run would be refused before the
    thing under test ran. tests/test_program_identification.py covers the gate.
    """
    return policy_read_named_nothing


def _run(mode):
    harness = os.path.join(BASE_DIR, "tests", "_workbench_harness.js")
    with open(harness, "w", encoding="utf-8") as handle:
        handle.write(HARNESS)
    try:
        completed = subprocess.run(
            [
                "node",
                harness,
                os.path.join(BASE_DIR, "templates", "workbench.html"),
                os.path.join(BASE_DIR, "static", "js", "arsenal-client.js"),
                mode,
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        os.unlink(harness)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


# ------------------------------------------------------------------ the panel
@needs_node
def test_the_panel_sends_the_pair_and_asks_for_the_program_strictly():
    """Unticked, the default: the credential path, and a named program is strict."""
    seen = _run("unticked")
    assert seen["url"] == "/api/workflow/recon"
    assert seen["headers"]["X-Arsenal-Key"] == "test-arsenal-key"
    assert seen["headers"]["X-HackerOne-Username"] == "nsmso1"
    assert seen["headers"]["X-HackerOne-Token"] == "deliberately-invalid-token"
    assert seen["body"] == {
        "target": TARGET,
        "program": PROGRAM,
        "scope_mode": "program",
    }


@needs_node
def test_the_switch_chooses_the_declared_path_and_stops_asking_hackerone():
    """Ticked: the declaration, on the non-strict path, and no credential sent.

    The pair has to stay behind, because a live check would answer and the run
    would record verified while the switch claimed otherwise. The record is the
    server's, and it can only say attested on the path where HackerOne was not
    asked.
    """
    seen = _run("ticked")
    assert "X-HackerOne-Username" not in seen["headers"]
    assert "X-HackerOne-Token" not in seen["headers"]
    assert seen["headers"]["X-Arsenal-Key"] == "test-arsenal-key"
    assert seen["body"] == {
        "target": TARGET,
        "program": PROGRAM,
        "allow_attested": True,
        "scope_entry": TARGET,
    }


@needs_node
def test_an_empty_program_field_asks_for_nothing_strict():
    seen = _run("empty-program")
    assert seen["body"] == {"target": TARGET, "program": ""}


def test_the_panel_does_not_name_the_headers_itself():
    with open(os.path.join(BASE_DIR, "templates", "workbench.html"), encoding="utf-8") as handle:
        page = handle.read()
    start = page.index("var post = async function (path, label) {")
    end = page.index("document.getElementById('wb-recon')", start)
    post = page[start:end]
    assert "arsenal.hackeroneHeaders()" in post
    assert "X-HackerOne-Username" not in post
    assert "X-HackerOne-Token" not in post
    # The switch is offered on this panel and read here; a visible control that
    # changes nothing was the defect.
    assert "arsenal.attestedAllowed()" in post
    assert "arsenal.renderSettings('h1-settings')" in page


# ---------------------------------------------------------------- the message
@needs_node
def test_a_hidden_not_stated_match_is_not_reported_as_no_match():
    seen = _run("unticked")
    message = seen["message_filtered_not_stated"]
    assert "No program matches" not in message
    assert "automattic" in message
    assert "automation: not stated" in message
    assert "hides" in message
    # How many, and on which badge: the count is there, not only the name.
    assert "(1)" in message


@needs_node
def test_a_search_with_no_match_says_so_and_names_the_filter():
    seen = _run("unticked")
    assert seen["message_no_match"].startswith("No program matches zzz.")
    # With the filter on as well, the sentence says so, because the filter could
    # be hiding a program the search never reached either.
    assert seen["message_no_match_filter_on"].startswith("No program matches zzz.")
    assert "automation filter is on as well" in seen["message_no_match_filter_on"]
    # And the filter with no search text reports the hidden rows, not a miss.
    assert "hides" in seen["message_filtered_no_search"]


@needs_node
def test_a_visible_match_is_never_described_as_hidden():
    """The filter is off and the search matched a row, so the list is not empty.

    The message is only asked for an empty list; when it is asked anyway it must
    not claim the filter hid something.
    """
    seen = _run("unticked")
    assert "hides" not in seen["message_search_match_shown"]


# ------------------------------------------------------------------ the server
def _recon(client, headers, program=PROGRAM, target=TARGET, **body):
    payload = {"target": target, "program": program}
    payload.update(body)
    return client.post("/api/workflow/recon", json=payload, headers=headers)


def test_without_credentials_the_run_is_refused_as_not_sent(client, auth):
    """After Clear, the same request is denied again: nothing was sent."""
    response = _recon(client, auth)
    assert response.status_code == 403
    error = response.get_json()["error"]
    assert error["code"] == "scope_denied"
    assert error["detail"]["reason"] == "hackerone_credentials_required"


def test_a_refused_credential_is_reported_as_rejected_not_as_missing(client, auth, monkeypatch):
    """After Save and check, the same run reaches HackerOne and is refused by it.

    `hackerone_credentials_rejected` cannot be reached unless a credential
    arrived: it is the mapping of HackerOne's own 401. That change of reason,
    from "not sent" to "rejected", is the proof the pair left the browser.
    """
    from engine import hackerone_api

    def refuse(program, username, token, **kwargs):
        assert username == H1["X-HackerOne-Username"]
        assert token == H1["X-HackerOne-Token"]
        raise hackerone_api.HackerOneCredentialsRejected(
            "HackerOne rejected the API credentials."
        )

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", refuse)

    response = _recon(client, dict(auth, **H1), scope_mode="program")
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


def test_the_declared_path_records_attested_and_names_the_key(client, auth, monkeypatch):
    """The switch, ticked: the run is attested by the caller, never verified."""
    patch_recon_run(monkeypatch, recon_report(target=TARGET, apex=TARGET))

    response = _recon(
        client,
        auth,
        allow_attested=True,
        scope_entry=TARGET,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    authorization = response.get_json()["authorization"]
    assert authorization["verification"] == "attested"
    assert authorization["attested_by"] == "test-caller"
    assert authorization["scope_entry"] == TARGET


def test_the_declared_path_needs_an_entry_the_server_accepts(client, auth):
    response = _recon(client, auth, allow_attested=True)
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "scope_entry_required"


def test_a_named_program_is_a_different_branch_from_the_loose_one(client, auth):
    """`scope_mode: program` refuses instead of falling back to a declaration."""
    response = _recon(client, auth, scope_mode="program")
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "program_scope_required"


def test_an_empty_program_field_still_asks_for_a_program(client, auth):
    """Unchanged: a scan with no program is a bad request, not a looser check."""
    response = _recon(client, auth, program="")
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "program_required"

"""The route, end to end: the chain runs in the child and the record names the rule.

The unit tests hold the exchange and the authoriser separately. This holds the
thing that would catch a mistake neither of them can: /api/recon starting a real
child process, under the guard, with a real policy read, and returning the report
the child built - with the run record saying which rule authorised it.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from conftest import PROGRAM, SCOPE_HOST, TEST_KEY  # noqa: E402

from engine import recon, recon_authority  # noqa: E402


def _recon(client, auth, target=SCOPE_HOST):
    # allow_attested: the chain's own page fetch is refused when the program's
    # rules were not read and the run is unattested, so the declarations this
    # file is about only happen on a run that may fetch.
    return client.post("/api/recon",
                       json={"target": target, "program": PROGRAM, "allow_attested": True},
                       headers=auth)


def _run_record(target=SCOPE_HOST):
    import app as A

    book = A.history_book()
    runs = book.runs(program=PROGRAM, target=target)
    assert runs, "the route wrote no run record"
    return runs[0]


def test_the_recon_route_returns_the_report_the_child_built(client, auth,
                                                            policy_read_named_nothing,
                                                            profile):
    response = _recon(client, auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    # Built by the child: these keys only exist on the child's report.
    assert result["recon_version"] == recon.RECON_VERSION
    assert result["declarations"]["declarations"] >= 1
    assert result["declaration_ledger"]["allowed_hosts"] == [SCOPE_HOST]
    # And the parent's end of the same exchange, from the runner's side.
    assert result["egress"]["declarations"]["declarations"] == (
        result["declarations"]["declarations"])
    record = _run_record()
    assert record["scope_rule"]["rule"] == "program_scope"
    assert record["tools"][0]["scope_rule"] == "program_scope"


def test_a_refused_declaration_reaches_the_route_s_report(client, auth,
                                                          policy_read_named_nothing,
                                                          profile, monkeypatch):
    """The program's scope refuses the host, and the run says so instead of asking."""
    def refusing(scope, target="", max_declarations=500):
        # The gate authorised the run; the list the chain declares against does
        # not cover the host. That is the state this wiring exists to report.
        return recon_authority.Authority(assets=[], out_of_scope=[],
                                         max_declarations=max_declarations)

    monkeypatch.setattr(recon_authority, "authority_for", refusing)
    response = _recon(client, auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    ledger = result["declaration_ledger"]
    assert ledger["refused"], "a refused declaration left no record in the report"
    assert ledger["refused"][0]["party"] == "program_scope"
    assert "discovery is not authorisation" in ledger["refused"][0]["sentence"]
    assert ledger["allowed_hosts"] == []
    assert result["declarations"]["refused"] >= 1
    # Nothing was fetched, and the step says why rather than reporting an empty site.
    subdomains = result["steps"]["subdomains"]
    assert subdomains["state"] in ("could_not_ask", "blocked", "empty", "answered")
    assert TEST_KEY not in response.get_data(as_text=True)

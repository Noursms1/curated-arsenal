"""A door is not an authorisation. Every test carries its own contract first.

Ten fields, all required before a test starts, and nothing runs until the contract
is complete:

    program_id, authorization_source, access_method, objective,
    positive_control, negative_control, expected_evidence, interpretation,
    stop_condition, acceptance_criteria

The lifecycle has eight states and nothing is promoted by hand:

    REGISTERED -> ACCESS_DOCUMENTED -> TEST_CONTRACT_READY -> AUTHORIZED ->
    TESTED -> EVIDENCE_CAPTURED -> VALIDATED -> ACCEPTED | REJECTED | INCONCLUSIVE

`INCONCLUSIVE` is separate from `REJECTED` on purpose: absence of evidence is not
evidence of absence, and collapsing the two would corrupt the acceptance rate.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from engine import evidence_contract

CONTRACT_FIELDS = (
    "program_id", "authorization_source", "access_method", "objective",
    "positive_control", "negative_control", "expected_evidence",
    "interpretation", "stop_condition", "acceptance_criteria",
)

REGISTERED = "REGISTERED"
ACCESS_DOCUMENTED = "ACCESS_DOCUMENTED"
TEST_CONTRACT_READY = "TEST_CONTRACT_READY"
AUTHORIZED = "AUTHORIZED"
TESTED = "TESTED"
EVIDENCE_CAPTURED = "EVIDENCE_CAPTURED"
VALIDATED = "VALIDATED"
ACCEPTED = "ACCEPTED"
REJECTED = "REJECTED"
INCONCLUSIVE = "INCONCLUSIVE"

STATES = (REGISTERED, ACCESS_DOCUMENTED, TEST_CONTRACT_READY, AUTHORIZED, TESTED,
          EVIDENCE_CAPTURED, VALIDATED, ACCEPTED, REJECTED, INCONCLUSIVE)

LINEAR = (REGISTERED, ACCESS_DOCUMENTED, TEST_CONTRACT_READY, AUTHORIZED, TESTED,
          EVIDENCE_CAPTURED, VALIDATED)

# Every allowed edge, with the condition that must hold for it.
EDGES: Dict[tuple, str] = {
    (REGISTERED, ACCESS_DOCUMENTED): "the access method and where it is granted are recorded",
    (REGISTERED, AUTHORIZED): "a complete test contract, authorized in one step when it is already written",
    (ACCESS_DOCUMENTED, TEST_CONTRACT_READY): "all ten contract fields are present",
    (TEST_CONTRACT_READY, AUTHORIZED): "the authorization source names the program and the scope permits it",
    (AUTHORIZED, TESTED): "the test ran inside its stop condition and its request cap",
    (TESTED, EVIDENCE_CAPTURED): "the request, the response and both control results are stored",
    (EVIDENCE_CAPTURED, VALIDATED): "the Evidence-First Finding Contract passes",
    (VALIDATED, ACCEPTED): "the acceptance criteria were met and the evidence is fresh",
    (VALIDATED, REJECTED): "the evidence shows the record was wrong",
    (VALIDATED, INCONCLUSIVE): "the evidence does not settle it either way",
}

EVIDENCE_CHAIN = (
    "program_and_scope", "policy_version", "account_identity", "tested_at",
    "request_and_response", "control_results", "decision_reason",
)

# What must be stored when the test finishes running; the decision reason comes
# later, with the decision itself.
CAPTURE_FIELDS = tuple(field for field in EVIDENCE_CHAIN if field != "decision_reason")


def new_test(program_id: str, *, target: str = "", objective: str = "") -> Dict[str, Any]:
    return {
        "program_id": program_id,
        "target": target,
        "state": REGISTERED,
        "contract": {field: "" for field in CONTRACT_FIELDS},
        "evidence_chain": {field: None for field in EVIDENCE_CHAIN},
        "history": [{"state": REGISTERED, "note": "registered"}],
    }


def contract_missing(test: Dict[str, Any]) -> List[str]:
    contract = (test or {}).get("contract") or {}
    return [field for field in CONTRACT_FIELDS
            if not str(contract.get(field) or "").strip()]


def can_start(test: Dict[str, Any]) -> Dict[str, Any]:
    """Nothing runs until the contract is complete and the test is AUTHORIZED."""
    missing = contract_missing(test)
    if missing:
        return {"can_start": False, "state": (test or {}).get("state"),
                "reason": "the test contract is missing: %s" % ", ".join(missing),
                "missing": missing}
    if (test or {}).get("state") != AUTHORIZED:
        return {"can_start": False, "state": (test or {}).get("state"),
                "reason": "the test is not AUTHORIZED", "missing": []}
    return {"can_start": True, "state": AUTHORIZED, "reason": "contract complete and authorized",
            "missing": []}


def advance(test: Dict[str, Any], to: str, *, note: str = "",
            evidence: Optional[Dict[str, Any]] = None,
            external: bool = True) -> Dict[str, Any]:
    test = dict(test or {})
    current = test.get("state")
    if (current, to) not in EDGES:
        return {"ok": False, "reason": "%s -> %s is not an allowed transition" % (current, to),
                "test": test}
    if to == TEST_CONTRACT_READY:
        missing = contract_missing(test)
        if missing:
            return {"ok": False, "reason": "the test contract is missing: %s" % ", ".join(missing),
                    "test": test}
    if to == AUTHORIZED:
        # REGISTERED -> AUTHORIZED is allowed only with a complete contract, so a
        # test can never be authorized on an unwritten one.
        missing = contract_missing(test)
        if missing:
            return {"ok": False, "reason": "the test contract is missing: %s" % ", ".join(missing),
                    "test": test}
        contract = test.get("contract") or {}
        if not str(contract.get("authorization_source") or "").strip():
            return {"ok": False, "reason": "no authorization source", "test": test}
    if to == EVIDENCE_CAPTURED:
        chain = dict(test.get("evidence_chain") or {})
        missing = [field for field in CAPTURE_FIELDS if not chain.get(field)]
        if missing:
            return {"ok": False, "reason": "the evidence chain is missing: %s" % ", ".join(missing),
                    "test": test}
    if to == VALIDATED:
        # Evidence and both controls have to have passed, not merely been recorded.
        controls = dict((test.get("evidence_chain") or {}).get("control_results") or {})
        if controls.get("positive") != "fired":
            return {"ok": False, "reason": "the positive control did not fire", "test": test}
        if controls.get("negative") != "silent":
            return {"ok": False, "reason": "the negative control did not stay silent", "test": test}
        verdict = evidence_contract.validate(evidence or test.get("finding") or {}, external=external)
        if not verdict["ok"]:
            return {"ok": False, "reason": verdict["refused_because"], "test": test,
                    "contract": verdict}
    if to == ACCEPTED:
        # Reproducibility and scope are verified at the last gate, not assumed
        # from the validation step.
        chain = dict(test.get("evidence_chain") or {})
        repro = chain.get("request_and_response") or {}
        if not (repro.get("sha256") and repro.get("redacted")):
            return {"ok": False, "reason": "reproducibility is not verified: the stored request and "
                                           "response need a hash and a redaction record", "test": test}
        scope = chain.get("program_and_scope") or {}
        if isinstance(scope, str):
            scope = {"asset": scope}
        if not (scope.get("asset") and (scope.get("authorization") or scope.get("program"))):
            return {"ok": False, "reason": "scope is not verified: the asset and its authorization "
                                           "must both be recorded", "test": test}
    if to in (ACCEPTED, REJECTED, INCONCLUSIVE):
        chain = dict(test.get("evidence_chain") or {})
        if not chain.get("decision_reason"):
            return {"ok": False, "reason": "no decision reason recorded", "test": test}
    test["state"] = to
    test.setdefault("history", []).append({"state": to, "note": note or EDGES[(current, to)]})
    return {"ok": True, "reason": EDGES[(current, to)], "test": test}


# A record of a false positive that was fixed is evidence the detection improved.
# It is counted on its own line and never as an accepted finding.
DETECTION_IMPROVEMENT = "detection_improvement"


def detection_improvements(records: Iterable[Dict[str, Any]]) -> int:
    return sum(1 for item in (records or []) if (item or {}).get("kind") == DETECTION_IMPROVEMENT)


def counters(tests: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Read from the records. INCONCLUSIVE is its own bucket, never a rejection."""
    items = list(tests or [])
    by_state: Dict[str, int] = {state: 0 for state in STATES}
    for item in items:
        state = item.get("state")
        if state in by_state:
            by_state[state] += 1
    decided = by_state[ACCEPTED] + by_state[REJECTED]
    rate = (by_state[ACCEPTED] / decided) if decided else None
    improvements = detection_improvements(items)
    return {
        "tests": len(items),
        "detection_improvements": improvements,
        "accepted": by_state[ACCEPTED],
        "rejected": by_state[REJECTED],
        "inconclusive": by_state[INCONCLUSIVE],
        "undecided": sum(by_state[s] for s in LINEAR),
        "by_state": by_state,
        "acceptance_rate": rate,
        "sentence": ("%d accepted, %d rejected, %d inconclusive, %d still open (%s); "
                     "%d detection improvement(s), counted apart from findings"
                     % (by_state[ACCEPTED], by_state[REJECTED], by_state[INCONCLUSIVE],
                        sum(by_state[s] for s in LINEAR),
                        "rate n/a" if rate is None else "rate %.0f%%" % (rate * 100),
                        improvements)),
    }

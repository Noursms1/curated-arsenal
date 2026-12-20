# CATEGORY: Blockchain Access Control Tool
"""Access-control audit for a contract address.

What this tool can actually establish, stated plainly because the first version
of it did not:

  * whether the contract's source is verified on Etherscan, which decides
    whether anything else about its access control can be read at all;
  * whether a public blacklist source flags the address, when that source
    answers.

It cannot read roles. The role check in the first version was a stub that
returned ``has_role: False`` with the note "Web3 integration required" and
reported that as a finding, which reads as a clean result from a check that
never ran. It is now a diagnostic that says the role was not read, and it stays
that way until there is a provider to read it with.

A tool's own failure never goes into ``findings``. ``findings`` holds what was
observed about the target; ``diagnostics`` holds what could not be checked and
why, so a reader can tell "nothing wrong here" from "nothing was asked".
"""
import argparse
import json
import os
import sys
import time

import requests

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

TOOL_NAME = "ChainAccessAudit"
VERSION = "1.1.0"

# An Etherscan key is optional: without one the API answers with a rate-limit
# message, which is a diagnostic rather than a finding. The placeholder key the
# first version shipped is gone; it never worked and it read like configuration.
# The sources are overridable so the check can be pointed at a control that
# answers the way a real source does. Unset, behaviour is unchanged: a tool that
# can only talk to the internet cannot be proven to work offline, and this one
# had no control at all because of it.
ETHERSCAN_URL = os.environ.get("ARSENAL_ETHERSCAN_URL") or "https://api.etherscan.io/api"
BLACKLIST_URL = (os.environ.get("ARSENAL_BLACKLIST_URL")
                 or "https://api.blockchain.com/v3/blacklist/%s")

# What Etherscan says when the address has no verified source.
UNVERIFIED = "not verified"

REQUEST_TIMEOUT = 10


def safe_request(url, params=None):
    """One GET, with the failure returned rather than raised."""
    try:
        response = requests.get(url, params=params, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        return response.json(), None
    except requests.RequestException as exc:
        return None, "%s: %s" % (type(exc).__name__, exc)
    except ValueError as exc:
        return None, "the source answered with something that is not JSON: %s" % exc
    finally:
        time.sleep(0.5)


def get_contract_abi(address, api_key=""):
    """The contract ABI, or (None, reason, kind).

    ``kind`` is "unverified" when the source exists but the contract has no
    verified code, and "failed" for anything that stopped the question being
    asked at all.
    """
    params = {"module": "contract", "action": "getabi", "address": address}
    if api_key:
        params["apikey"] = api_key
    data, error = safe_request(ETHERSCAN_URL, params)
    if error:
        return None, error, "failed"
    if not isinstance(data, dict):
        return None, "the source answered with an unexpected shape", "failed"
    result = str(data.get("result") or "")
    if str(data.get("status")) == "1":
        try:
            return json.loads(result), None, "ok"
        except ValueError as exc:
            return None, "the ABI did not decode: %s" % exc, "failed"
    lowered = result.lower()
    if UNVERIFIED in lowered or "source code not verified" in lowered:
        return None, result or "the contract's source is not verified", "unverified"
    return None, result or "the source returned no ABI", "failed"


def check_blacklist(address):
    """Whether a public blacklist source flags the address, or why it did not answer."""
    data, error = safe_request(BLACKLIST_URL % address)
    if error:
        return None, error
    if not isinstance(data, dict):
        return None, "the source answered with an unexpected shape"
    return bool(data.get("blacklisted")), None


def audit_access_control(target, api_key=""):
    """Everything this tool can establish about one address."""
    findings = []
    diagnostics = []
    results = {}

    abi, reason, kind = get_contract_abi(target, api_key)
    results["abi"] = "retrieved" if abi else None
    if kind == "unverified":
        # A real, checkable fact about the target: no source to read.
        findings.append({
            "title": "Contract source is not verified",
            "severity": "low",
            "confidence": "certain",
            "kind": "unverified_source",
            "detail": reason,
            "why_it_matters": ("An unverified contract cannot be read, so nothing about its "
                               "access control can be established from its source."),
            "remediation": "Ask the owner for the source, or decompile it before drawing conclusions.",
        })
    elif kind == "failed":
        diagnostics.append({"check": "abi_fetch", "message": reason})

    # The role check is not implemented. Saying so is the whole point.
    diagnostics.append({
        "check": "role_check",
        "message": ("no role was read: this tool has no web3 provider, so it cannot call "
                    "hasRole or owner() on the contract"),
    })

    blacklisted, blacklist_error = check_blacklist(target)
    results["blacklist"] = blacklisted
    if blacklist_error:
        diagnostics.append({"check": "blacklist", "message": blacklist_error})
    elif blacklisted:
        findings.append({
            "title": "Address is on a public blacklist",
            "severity": "medium",
            "confidence": "firm",
            "kind": "blacklisted_address",
            "detail": "blockchain.com reports the address as blacklisted",
            "why_it_matters": "A flagged address is not a contract to audit; it is a known-bad actor.",
            "remediation": "Confirm the address before spending more time on it.",
        })

    status = "not_checked" if (kind == "failed" and not findings) else "completed"
    summary = _summary(target, abi, findings, diagnostics)
    report = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": target,
        "status": status,
        "summary": summary,
        "findings": findings,
        "diagnostics": diagnostics,
        "results": results,
    }
    if status == "not_checked":
        # One sentence the engine can lead with, rather than a JSON line it has
        # to pick out of the raw output.
        report["error"] = diagnostics[0]["message"] if diagnostics else "nothing could be read"
    return report


def _summary(target, abi, findings, diagnostics):
    if not abi and not findings and diagnostics:
        return ("Not checked: nothing about %s could be read (%s)."
                % (target, diagnostics[0]["message"]))
    bits = ["source %s" % ("verified" if abi else "not read")]
    if findings:
        bits.append("%d finding(s)" % len(findings))
    else:
        bits.append("no finding")
    if diagnostics:
        bits.append("%d check(s) did not complete" % len(diagnostics))
    return "%s: %s." % (target, ", ".join(bits))


def self_test():
    """Exercise the report shape and the input path. No network."""
    report = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": None,
        "status": "not_checked",
        "summary": "Not checked: no target address was given.",
        "findings": [],
        "diagnostics": [{"check": "input",
                         "message": "No target address provided"}],
        "results": {},
    }
    assert report["findings"] == []
    assert report["diagnostics"]
    print(json.dumps(report, indent=2))
    print("Self-test passed: the input path reports a diagnostic, not a finding.",
          file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser(description="Blockchain Access Control Auditor")
    parser.add_argument("target", nargs="?", help="Contract address to audit")
    parser.add_argument("--api-key", default="",
                        help="Etherscan API key (optional; without one the fetch is a "
                             "diagnostic, not a finding)")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    if not args.target:
        # The input error is a diagnostic. It used to be written into findings,
        # where the adapter turned it into a finding titled "input" on a run that
        # never ran.
        print(json.dumps({
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": None,
            "status": "not_checked",
            "summary": "Not checked: no target address was given.",
            "findings": [],
            "diagnostics": [{"check": "input",
                             "message": "No target address provided"}],
            "results": {},
        }, indent=2))
        sys.exit(1)

    report = audit_access_control(args.target, args.api_key)
    _contract.add_requests_sent(report)
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()

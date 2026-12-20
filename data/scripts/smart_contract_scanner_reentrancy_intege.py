#!/usr/bin/env python3
"""
CATEGORY: Smart Contract Security
TECHNIQUES: Static Analysis, Pattern Matching, Heuristic Detection
CHAIN_CONTRIBUTIONS: Supports Ethereum, Binance Smart Chain, Polygon, Avalanche, Fantom
"""

import argparse
import json
import os
import re
import sys
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()


TIMEOUT = 10
RATE_LIMIT = 0.5  # seconds

def rate_limited_request(url):
    """Perform a GET request with timeout and rate limiting."""
    try:
        time.sleep(RATE_LIMIT)
        req = Request(url, headers={'User-Agent': 'AutonomousForgeScanner/1.0'})
        with urlopen(req, timeout=TIMEOUT) as resp:
            return resp.read().decode('utf-8')
    except (URLError, HTTPError) as e:
        return None

def fetch_source_from_etherscan(address, api_key):
    """Retrieve verified Solidity source code from Etherscan-compatible APIs."""
    base = "https://api.etherscan.io/api"
    params = {
        "module": "contract",
        "action": "getsourcecode",
        "address": address,
        "apikey": api_key
    }
    url = f"{base}?{urlencode(params)}"
    data = rate_limited_request(url)
    if not data:
        return None
    try:
        obj = json.loads(data)
        if obj.get("status") != "1" or not obj.get("result"):
            return None
        source = obj["result"][0].get("SourceCode", "")
        # Etherscan may wrap source in JSON if multiple files
        if source.startswith("{") and source.endswith("}"):
            try:
                multi = json.loads(source)
                # Concatenate all files
                source = "\n".join(multi.get("sources", {}).values())
            except json.JSONDecodeError:
                pass
        return source
    except json.JSONDecodeError:
        return None

def detect_reentrancy(source):
    """Heuristic detection of reentrancy patterns."""
    findings = []
    # Modern Solidity writes an external call as `target.call{value: x}("")`, not
    # `call.value(x)`. Matching only the old forms missed every contract written
    # since 0.6, which is most of them.
    pattern = re.compile(r"(\.call\{|\.call\(|call\.value\(|\.send\(|\.transfer\()")
    lines = source.splitlines()
    for i, line in enumerate(lines, 1):
        match = pattern.search(line)
        if match:
            # Look for state changes after the call on subsequent lines. The
            # slice used to start one line late, and the word pattern said
            # `balance` where contracts write `balances`, so the canonical
            # reentrancy example was never reported.
            # The state write can be on the same line as the call - minified and
            # one-line functions are common - so the rest of the line counts too.
            post_lines = [line[match.end():]] + lines[i:i + 8]
            # A state write is an assignment to something that already exists -
            # `b[msg.sender] = 0` or `count = 0` - and the earlier rule only
            # recognised it when the line happened to contain the words
            # "balances", "mapping" or "uint", which no real contract writes.
            if any(re.search(r"\b[A-Za-z_]\w*(\[[^\]]*\])?\s*(=|\+=|-=)(?!=)", pl)
                   for pl in post_lines):
                findings.append({
                    "type": "reentrancy",
                    "line": i,
                    "description": "Potential reentrancy: external call before state update"
                })
    return findings

def detect_integer_overflow(source):
    """Detect usage of unchecked arithmetic (pre-0.8 Solidity) or unsafe math."""
    findings = []
    unchecked_pattern = re.compile(r"\bunchecked\s*\{")
    for i, line in enumerate(source.splitlines(), 1):
        if unchecked_pattern.search(line):
            findings.append({
                "type": "integer_overflow",
                "line": i,
                "description": "Unchecked block may allow integer overflow/underflow"
            })
    # Detect usage of SafeMath absence in older versions
    if "pragma solidity ^0.7" in source or "pragma solidity ^0.6" in source:
        if not re.search(r"using\s+SafeMath\s+for", source):
            findings.append({
                "type": "integer_overflow",
                "line": 0,
                "description": "SafeMath not used in Solidity <0.8"
            })
    return findings

MODIFIER_HINTS = ("onlyOwner", "onlyAdmin", "onlyRole", "onlyGovernance",
                  "onlyMinter", "onlyController", "require(msg.sender")


def detect_access_control(source):
    """State-changing functions that carry no access modifier.

    A view or pure function cannot change anything, a constructor runs once, and
    internal/private functions are not reachable from outside, so none of those
    are worth reporting. The old pattern reported all of them.
    """
    findings = []
    func_pattern = re.compile(
        r"function\s+(\w+)\s*\([^)]*\)\s*([^{;]*)")
    for i, line in enumerate(source.splitlines(), 1):
        m = func_pattern.search(line)
        if not m:
            continue
        func_name, tail = m.group(1), m.group(2) or ""
        if func_name in ("constructor", "fallback", "receive"):
            continue
        if re.search(r"\b(view|pure|internal|private)\b", tail):
            continue
        if any(hint in tail for hint in MODIFIER_HINTS):
            continue
        findings.append({
            "type": "access_control",
            "line": i,
            "description": "Function '%s' changes state and carries no access modifier"
                           % func_name,
        })
    return findings

def detect_unchecked_calls(source):
    """Detect low-level calls whose return values are ignored."""
    findings = []
    # msg.sender.call(...) is as unchecked as address(x).call(...), and the old
    # pattern only matched the second form.
    pattern = re.compile(r"\.\s*(call|delegatecall|staticcall)\s*[.(]")
    for i, line in enumerate(source.splitlines(), 1):
        if pattern.search(line) and not re.search(r"=\s*.*\.", line):
            findings.append({
                "type": "unchecked_call",
                "line": i,
                "description": "Low-level call result not checked"
            })
    return findings

def analyze_source(source):
    """Run all detection modules and aggregate findings."""
    findings = []
    findings.extend(detect_reentrancy(source))
    findings.extend(detect_integer_overflow(source))
    findings.extend(detect_access_control(source))
    findings.extend(detect_unchecked_calls(source))
    return findings

SEVERITY = {
    "reentrancy": ("high", "An external call before the state update lets the callee "
                           "re-enter and act on the old state."),
    "integer_overflow": ("medium", "An unchecked block wraps on overflow, so a value "
                                   "becomes one the attacker chose."),
    "unchecked_call": ("medium", "A low-level call whose result is ignored fails "
                                 "silently, and the code carries on as if it worked."),
    "access_control": ("low", "A state-changing function without a modifier is reachable "
                              "by anyone unless something else guards it."),
}


def as_findings(raw, target):
    out = []
    for item in raw:
        kind = str(item.get("type") or "finding")
        severity, why = SEVERITY.get(kind, ("low", "The pattern is worth a look."))
        where = "line %s" % item.get("line") if item.get("line") else "the source"
        out.append(_contract.finding(
            title="%s at %s" % (str(item.get("description") or kind).rstrip("."),
                                where),
            severity=severity,
            kind="solidity_%s" % kind,
            detail=str(item.get("description") or kind),
            checked="matched the %s pattern in the source of %s" % (kind, target),
            evidence_items=[_contract.evidence("source", where,
                                               str(item.get("description") or kind))],
            why_it_matters=why,
            remediation="Confirm by hand; this is a pattern match, not a proof.",
        ))
    return out


def build_output(tool, version, target, status, technologies, findings, **kwargs):
    """Construct standardized JSON output."""
    return json.dumps(_contract.report(
        tool=tool,
        target=target,
        status=status,
        findings=findings,
        results={"technologies": technologies, **kwargs},
        diagnostics=kwargs.pop("diagnostics", []) if "diagnostics" in kwargs else [],
        error=kwargs.get("error"),
        extra={"version": version},
    ), indent=2)

def run_scan(address=None, source_path=None):
    target = address if address else source_path
    technologies = ["Solidity"]
    if address:
        api_key = os.getenv("ETHERSCAN_API_KEY")
        if not api_key:
            # No key, no source, no scan. This used to arrive as a finding of
            # type "config".
            return build_output("SmartContractScanner", "1.0", target, "not_checked",
                                technologies, [], error="ETHERSCAN_API_KEY is not set",
                                diagnostics=[{"check": "config",
                                              "message": "ETHERSCAN_API_KEY is not set, so "
                                                         "the source could not be fetched"}])
        source = fetch_source_from_etherscan(address, api_key)
        if not source:
            return build_output("SmartContractScanner", "1.0", target, "not_checked",
                                technologies, [], error="the source could not be retrieved",
                                diagnostics=[{"check": "fetch",
                                              "message": "Etherscan returned no verified "
                                                         "source for %s" % address}])
    else:
        try:
            with open(source_path, "r", encoding="utf-8") as f:
                source = f.read()
        except Exception as e:
            return build_output("SmartContractScanner", "1.0", target, "not_checked",
                                technologies, [], error=str(e),
                                diagnostics=[{"check": "read", "message": str(e)}])
    raw = analyze_source(source)
    findings = as_findings(raw, target)
    return build_output("SmartContractScanner", "1.0", target, "completed", technologies,
                        findings, source_findings=len(raw))

def self_test():
    """Offline: a contract that does all four things, and a clean one."""
    vulnerable_contract = """
pragma solidity ^0.6.0;
contract Vulnerable {
    mapping(address => uint) public balances;
    function withdraw(uint _amount) public {
        require(balances[msg.sender] >= _amount);
        msg.sender.call.value(_amount)();
        balances[msg.sender] -= _amount;
    }
    function add(uint a, uint b) public pure returns (uint) {
        unchecked {
            return a + b;
        }
    }
    function open() public {
        balances[msg.sender] = 0;
    }
}
"""
    clean_contract = """
pragma solidity ^0.8.0;
contract Clean {
    mapping(address => uint) public balances;
    function balanceOf(address who) public view returns (uint) {
        return balances[who];
    }
}
"""
    raw = analyze_source(vulnerable_contract)
    detected = {item["type"] for item in raw}
    expected = {"reentrancy", "integer_overflow", "unchecked_call", "access_control"}
    clean = analyze_source(clean_contract)
    passed = expected.issubset(detected) and not clean
    print(json.dumps(_contract.report(
        tool="SmartContractScanner",
        target="local fixtures",
        status="self-test passed" if passed else "self-test failed",
        summary="Self-test %s: %d of %d patterns on the vulnerable fixture, %d on the "
                "clean one." % ("passed" if passed else "failed", len(detected & expected),
                                len(expected), len(clean)),
        findings=as_findings(raw, "fixture") if passed else [],
        results={"detected": sorted(detected), "clean_findings": len(clean)},
        diagnostics=[] if passed else [{"check": "self_test",
                                        "message": "expected %s, got %s"
                                                   % (sorted(expected), sorted(detected))}],
        error=None if passed else "the fixtures did not produce the expected patterns",
        extra={"version": "1.0"},
    ), indent=2))
    return passed


def main():
    parser = argparse.ArgumentParser(description="Advanced Smart Contract Security Scanner")
    # Not required: --self-test has to be runnable on its own.
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--address", help="Contract address to scan (requires ETHERSCAN_API_KEY)")
    group.add_argument("--source", help="Path to local Solidity source file")
    parser.add_argument("--self-test", action="store_true", help="Run built‑in self test and exit")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(0 if self_test() else 1)

    if not (args.address or args.source):
        print(json.dumps(_contract.not_checked(
            tool="SmartContractScanner", target=None,
            reason="give --address or --source", check="input"), indent=2))
        sys.exit(1)

    result_json = run_scan(address=args.address, source_path=args.source)
    print(result_json)
    sys.exit(0 if '"status": "completed"' in result_json else 1)

if __name__ == "__main__":
    main()
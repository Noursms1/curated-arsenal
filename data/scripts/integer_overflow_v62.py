# CATEGORY: Blockchain - Integer Overflow Detection Tool
import argparse
import json
import re
import sys
import time
from typing import List, Dict, Any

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


TOOL_NAME = "IntOverflowScanner"
VERSION = "1.0.0"
SLEEP_INTERVAL = 0.5
ETHERSCAN_API = "https://api.etherscan.io/api"
ETHERSCAN_API_KEY = "YourApiKeyToken"  # Replace with a valid API key or set via env


def fetch_contract_source(address: str) -> str:
    """Fetch verified Solidity source code from Etherscan."""
    params = {
        "module": "contract",
        "action": "getsourcecode",
        "address": address,
        "apikey": ETHERSCAN_API_KEY,
    }
    try:
        response = requests.get(ETHERSCAN_API, params=params, timeout=10)
        time.sleep(SLEEP_INTERVAL)
        response.raise_for_status()
        data = response.json()
        if data.get("status") == "1" and data.get("result"):
            return data["result"][0].get("SourceCode", "")
    except Exception as e:
        return ""
    return ""


def fetch_contract_bytecode(address: str) -> str:
    """Fetch contract bytecode via Etherscan."""
    params = {
        "module": "proxy",
        "action": "eth_getCode",
        "address": address,
        "tag": "latest",
        "apikey": ETHERSCAN_API_KEY,
    }
    try:
        response = requests.get(ETHERSCAN_API, params=params, timeout=10)
        time.sleep(SLEEP_INTERVAL)
        response.raise_for_status()
        data = response.json()
        if data.get("result"):
            return data["result"]
    except Exception:
        return ""
    return ""


def analyze_source_code(source: str) -> List[Dict[str, Any]]:
    """Detect unsafe integer operations in Solidity source."""
    findings = []
    # Simple regex patterns for unsafe arithmetic
    # The target of an assignment is often an indexed slot - `balances[msg.sender]
    # = balances[msg.sender] + amount` - and the old pattern only accepted three
    # bare identifiers, so the ordinary shape of a token balance was invisible.
    target = r"([A-Za-z_]\w*(?:\[[^\]]*\])?)"
    operand = r"([^;=+\-*/]+?)"
    patterns = {
        "addition": target + r"\s*=\s*" + operand + r"\s*\+\s*" + operand + r";",
        "subtraction": target + r"\s*=\s*" + operand + r"\s*-\s*" + operand + r";",
        "multiplication": target + r"\s*=\s*" + operand + r"\s*\*\s*" + operand + r";",
        "division": target + r"\s*=\s*" + operand + r"\s*/\s*" + operand + r";",
    }
    for op, pattern in patterns.items():
        for match in re.finditer(pattern, source):
            line_no = source[: match.start()].count("\n") + 1
            findings.append(
                {
                    "type": "unsafe_{}".format(op),
                    "description": f"Potential integer overflow/underflow in {op} operation.",
                    "line": line_no,
                    "code": match.group(0).strip(),
                }
            )
    return findings


def analyze_bytecode(bytecode: str) -> List[Dict[str, Any]]:
    """Very basic heuristic: look for arithmetic opcodes without overflow checks."""
    findings = []
    # Opcodes for ADD, SUB, MUL, DIV (0x01, 0x03, 0x02, 0x04)
    # This is a placeholder; real analysis would be more complex.
    unsafe_ops = {"01": "ADD", "02": "MUL", "03": "SUB", "04": "DIV"}
    for opcode, name in unsafe_ops.items():
        if opcode in bytecode:
            findings.append(
                {
                    "type": "bytecode_unsafe_{}".format(name.lower()),
                    "description": f"Bytecode contains {name} opcode which may be unsafe without checks.",
                }
            )
    return findings


def simulate_overflow(address: str) -> List[Dict[str, Any]]:
    """Attempt to trigger overflow via a JSON-RPC call to a local node."""
    findings = []
    payload = {
        "jsonrpc": "2.0",
        "method": "eth_call",
        "params": [
            {
                "to": address,
                "data": "0x",  # Placeholder: actual function selector + max uint256 args needed
            },
            "latest",
        ],
        "id": 1,
    }
    try:
        response = requests.post("http://127.0.0.1:8545", json=payload, timeout=10)
        time.sleep(SLEEP_INTERVAL)
        response.raise_for_status()
        result = response.json()
        if "error" in result:
            findings.append(
                {
                    "type": "simulation_error",
                    "description": f"Simulation error: {result['error'].get('message')}",
                }
            )
        else:
            # If call succeeded, we can't be sure; just note that simulation ran.
            findings.append(
                {
                    "type": "simulation_success",
                    "description": "Simulation executed without RPC error (overflow not detected).",
                }
            )
    except Exception as e:
        findings.append(
            {
                "type": "simulation_exception",
                "description": f"Exception during simulation: {str(e)}",
            }
        )
    return findings


def checked_arithmetic(source: str) -> bool:
    """Solidity 0.8 and later revert on overflow, so `a + b` is not a finding there."""
    for match in re.finditer(r"pragma\s+solidity\s+([^;]+);", source or ""):
        spec = match.group(1)
        version = re.search(r"0\.(\d+)", spec)
        if version and int(version.group(1)) >= 8:
            return True
        if "^0.8" in spec or ">=0.8" in spec:
            return True
    return False


def describe(raw, source, target):
    """Turn the regex rows into findings, and be honest about the bytecode guess."""
    checked = checked_arithmetic(source)
    out = []
    for item in raw:
        op = str(item.get("type") or "").replace("unsafe_", "").replace("bytecode_", "")
        where = item.get("line")
        code = str(item.get("code") or "")
        if item.get("type", "").startswith("bytecode_"):
            # The bytecode check fires on any contract that adds or multiplies,
            # which is nearly all of them: it cannot see the checks around the
            # opcode. It is recorded as a note, never as a finding.
            continue
        out.append(_contract.finding(
            title="Unchecked %s in %s%s" % (op or "arithmetic", target,
                                            (" line %s" % where) if where else ""),
            severity="low" if checked else "medium",
            kind="integer_overflow",
            detail=("%s, and the pragma says 0.8 or later, where the compiler reverts on "
                    "overflow - worth confirming the value cannot be user-controlled and "
                    "unbounded" % code) if checked else code,
            checked="matched the arithmetic patterns in the source of %s" % target,
            evidence_items=[_contract.evidence(
                "source", ("line %s" % where) if where else "source", code)],
            why_it_matters="An overflow wraps the value, so a balance becomes a number the "
                           "attacker chose.",
            remediation=("Use Solidity 0.8 or later, or SafeMath, and check the value's "
                         "bounds."),
        ))
    return out


def run_analysis(target: str, is_address: bool) -> Dict[str, Any]:
    raw = []
    results = {}
    diagnostics = []

    source = ""
    if is_address:
        source = fetch_contract_source(target) or ""
        if source:
            src_findings = analyze_source_code(source)
            raw.extend(src_findings)
            results["source_analysis"] = {"found": len(src_findings)}
        else:
            results["source_analysis"] = {"found": 0, "note": "Source not verified or unavailable"}
            diagnostics.append({"check": "source",
                                "message": "no verified source for %s, so the source check "
                                           "did not run" % target})

        bytecode = fetch_contract_bytecode(target)
        if bytecode:
            byte_findings = analyze_bytecode(bytecode)
            results["bytecode_analysis"] = {
                "found": len(byte_findings),
                "note": "opcode presence only: this cannot tell checked from unchecked "
                        "arithmetic, so it is not reported as a finding",
            }
        else:
            results["bytecode_analysis"] = {"found": 0, "note": "Bytecode fetch failed"}
            diagnostics.append({"check": "bytecode",
                                "message": "the bytecode of %s could not be read" % target})

        sim_findings = simulate_overflow(target)
        raw.extend(sim_findings)
        results["simulation"] = {"found": len(sim_findings)}
    else:
        try:
            with open(target, "r", encoding="utf-8") as f:
                source = f.read()
            src_findings = analyze_source_code(source)
            raw.extend(src_findings)
            results["source_file_analysis"] = {"found": len(src_findings)}
        except Exception as e:
            results["source_file_analysis"] = {"found": 0, "error": str(e)}
            diagnostics.append({"check": "source", "message": "%s: %s" % (target, e)})

    if source and checked_arithmetic(source):
        # A 0.8 contract reverts on overflow, so the same arithmetic is not a
        # finding there. It used to be reported with a note, which meant a clean
        # file and a vulnerable one produced the same count.
        for item in raw:
            diagnostics.append({"check": "arithmetic",
                                "message": "%s at line %s is checked by the compiler"
                                           % (item.get("type"), item.get("line"))})
        raw = []
    findings = describe(raw, source, target)
    return _contract.report(
        tool=TOOL_NAME,
        target=target,
        status="completed" if (source or results.get("simulation")) else "not_checked",
        summary=("%s: %d finding(s) from the %s analysis%s."
                 % (target, len(findings),
                    "source" if source else "simulation",
                    "; the compiler checks this arithmetic, so nothing is reported"
                    if checked_arithmetic(source) else "")),
        findings=findings,
        results=results,
        diagnostics=diagnostics,
        error=None if (source or results.get("simulation")) else "nothing could be read",
        extra={"version": VERSION},
    )


def self_test() -> bool:
    """Run minimal internal tests to verify functionality."""
    test_source = """
    pragma solidity ^0.8.0;
    contract Test {
        function unsafeAdd(uint256 a, uint256 b) public pure returns (uint256) {
            uint256 c = a + b;
            return c;
        }
    }
    """
    findings = analyze_source_code(test_source)
    return any(f["type"] == "unsafe_addition" for f in findings)


def main():
    parser = argparse.ArgumentParser(description="Integer overflow detection tool for blockchain contracts.")
    # Optional: --self-test has to be runnable on its own.
    parser.add_argument("target", nargs="?", help="Contract address (0x...) or path to Solidity source file.")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑tests and exit.")
    args = parser.parse_args()

    if args.self_test:
        passed = self_test()
        output = {
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": "self-test",
            "status": "self-test passed" if passed else "self-test failed",
            "findings": [],
            "diagnostics": [] if passed else [{"check": "self_test",
                                              "message": "a fixture did not match"}],
            "results": {"self_test_passed": passed},
        }
        print(json.dumps(output, indent=2))
        sys.exit(0 if passed else 1)

    if not args.target:
        print(json.dumps(_contract.not_checked(
            tool=TOOL_NAME, target=None,
            reason="no contract address or Solidity file was given", check="input"), indent=2))
        sys.exit(1)
    is_address = bool(re.fullmatch(r"0x[a-fA-F0-9]{40}", args.target.strip()))
    report = run_analysis(args.target, is_address)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
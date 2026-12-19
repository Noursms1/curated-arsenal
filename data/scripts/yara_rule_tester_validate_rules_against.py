#!/usr/bin/env python3
"""
CATEGORY: Malware Analysis
TECHNIQUES: YARA rule validation, sample scanning, automated reporting
CHAIN_CONTRIBUTIONS: Integrates yara-python, requests, json, and pathlib for a secure, multi‑functional YARA testing suite.
"""

import argparse
import json
import sys
import time
import tempfile
import hashlib
from pathlib import Path
from typing import List, Dict, Any

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

import yara

# yara-python 4.x exports `Error`; `YaraError` is the name older docs use and
# does not exist, so every except clause here raised AttributeError instead of
# reporting the compile or scan failure - the tool could not scan at all.
YARA_ERROR = getattr(yara, "YaraError", None) or getattr(yara, "Error", Exception)
import requests

# Constants
TOOL_NAME = "YaraForge"
VERSION = "1.0.0"
DEFAULT_TIMEOUT = 10  # seconds
RATE_LIMIT = 0.5  # seconds between network requests


def rate_limited_request(method: str, url: str, **kwargs) -> requests.Response:
    """Perform a rate‑limited HTTP request."""
    time.sleep(RATE_LIMIT)
    try:
        response = requests.request(method, url, timeout=DEFAULT_TIMEOUT, **kwargs)
        response.raise_for_status()
        return response
    except requests.RequestException as e:
        raise RuntimeError(f"Network request failed for {url}: {e}") from e


def load_rules(rules_path: Path) -> yara.Rules:
    """Compile YARA rules from a file, raising on syntax errors."""
    try:
        compiled = yara.compile(filepath=str(rules_path))
        return compiled
    except YARA_ERROR as e:
        raise RuntimeError(f"Failed to compile YARA rules at {rules_path}: {e}") from e


def fetch_sample(url: str, dest_dir: Path) -> Path:
    """Download a sample from a URL into dest_dir, returning the file path."""
    try:
        resp = rate_limited_request("GET", url, stream=True, verify=True)
        # Use SHA256 of URL as filename to avoid collisions
        sha = hashlib.sha256(url.encode()).hexdigest()
        out_path = dest_dir / f"{sha}.bin"
        with out_path.open("wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)
        return out_path
    except Exception as e:
        raise RuntimeError(f"Could not fetch sample from {url}: {e}") from e


def _instances(item):
    """Every place one string matched.

    yara-python 4.x hands back a StringMatch with `identifier` and `instances`;
    the older shape was a flat (offset, identifier, data) tuple. The old code
    subscripted the object, so every match raised TypeError and was recorded as a
    scan error - the tool could never report a match.
    """
    instances = getattr(item, "instances", None)
    if instances is None:
        if isinstance(item, (tuple, list)) and len(item) >= 3:
            return [{"offset": item[0], "identifier": item[1], "data": item[2]}]
        return []
    identifier = getattr(item, "identifier", None)
    out = []
    for instance in instances:
        out.append({
            "offset": getattr(instance, "offset", None),
            "identifier": identifier,
            "data": bytes(getattr(instance, "matched_data", b"") or b""),
        })
    return out


def scan_sample(rules: yara.Rules, sample_path: Path) -> List[Dict[str, Any]]:
    """Run YARA rules against a single sample, returning match details."""
    try:
        matches = rules.match(filepath=str(sample_path))
        findings = []
        for match in matches:
            findings.append({
                "rule": match.rule,
                "tags": list(match.tags),
                "meta": dict(match.meta),
                # yara-python 4.x hands back StringMatch objects, not the
                # (offset, identifier, data) tuples the old code subscripted, so
                # every match raised TypeError and was recorded as a scan error.
                "strings": [{"offset": item["offset"],
                             "identifier": item["identifier"],
                             "data": item["data"].hex()}
                            for match_string in match.strings
                            for item in _instances(match_string)],
            })
        return findings
    except YARA_ERROR as e:
        raise RuntimeError(f"Scanning failed for {sample_path}: {e}") from e


def generate_report(
    target: List[str],
    status: str,
    findings: Dict[str, List[Dict[str, Any]]],
    diagnostics=None,
) -> Dict[str, Any]:
    """Construct the standardized JSON report.

    `findings` was the list of sample paths that matched something, which says
    nothing about what matched: a rule named Ransomware and a rule named
    Suspicious_String both arrived as a file path.
    """
    described = []
    for sample, matches in findings.items():
        if isinstance(matches, dict) and matches.get("error"):
            continue
        for match in matches or []:
            strings = match.get("strings") or []
            shown = []
            for item in strings[:10]:
                data = str(item.get("data") or "")
                shown.append("%s at %s: %s" % (item.get("identifier"), item.get("offset"),
                                               data[:60] + ("..." if len(data) > 60 else "")))
            meta = match.get("meta") or {}
            severity = str(meta.get("severity") or "").lower()
            if severity not in ("critical", "high", "medium", "low", "info"):
                severity = "high"
            described.append(_contract.finding(
                title="YARA rule %s matched %s" % (match.get("rule"), os.path.basename(sample)),
                severity=severity,
                kind="yara_match",
                detail=str(meta.get("description") or meta.get("desc")
                           or "rule %s matched" % match.get("rule")),
                checked="ran the compiled rules over %s" % sample,
                evidence_items=[_contract.evidence(
                    "file", os.path.basename(sample),
                    "tags: %s; %d string match(es); %s"
                    % (", ".join(match.get("tags") or []) or "none", len(strings),
                       "; ".join(shown[:3])))],
                why_it_matters="The rule was written to describe something dangerous, and "
                               "this file matches it.",
                remediation="Handle the file as untrusted and confirm the match by hand.",
            ))
    diagnostics = list(diagnostics or [])
    for sample, matches in findings.items():
        if isinstance(matches, dict) and matches.get("error"):
            diagnostics.append({"check": "scan", "message": "%s: %s"
                                                       % (sample, matches["error"])})
    return _contract.report(
        tool=TOOL_NAME,
        target=target,
        status=status,
        findings=described,
        results=findings,
        diagnostics=diagnostics,
        error=(diagnostics[0]["message"] if status == "not_checked" and diagnostics else None),
        extra={"version": VERSION, "technologies": ["YARA"]},
    )


def process_inputs(
    rules_path: Path,
    sample_paths: List[Path],
    urls: List[str],
    output_path: Path
) -> None:
    """Main processing pipeline."""
    try:
        compiled_rules = load_rules(rules_path)
    except Exception as e:
        report = generate_report([], "failure", {})
        report["error"] = str(e)
        output_path.write_text(json.dumps(report, indent=2))
        sys.exit(1)

    temp_dir = None
    all_samples = list(sample_paths)  # copy
    fetched = []
    if urls:
        temp_dir = Path(tempfile.mkdtemp(prefix="yara_forge_"))
        for url in urls:
            try:
                fetched_path = fetch_sample(url, temp_dir)
                fetched.append(fetched_path)
                all_samples.append(fetched_path)
            except Exception as e:
                # Continue with other URLs, but note the error later
                report = generate_report([url], "failure", {})
                report["error"] = str(e)
                output_path.write_text(json.dumps(report, indent=2))
                sys.exit(1)

    results = {}
    for sample in all_samples:
        try:
            findings = scan_sample(compiled_rules, sample)
            results[str(sample)] = findings
        except Exception as e:
            results[str(sample)] = {"error": str(e)}

    report = generate_report(
        target=[str(p) for p in all_samples],
        status="completed",
        findings=results
    )
    output_path.write_text(json.dumps(report, indent=2))
    # The report went to a file and stdout got "Report written to ...", so the
    # engine - which reads stdout - saw no findings at all. Both now.
    print(json.dumps(report, indent=2))

    # Cleanup temporary directory if used
    if temp_dir and temp_dir.is_dir():
        for child in temp_dir.iterdir():
            try:
                child.unlink()
            except Exception:
                pass
        try:
            temp_dir.rmdir()
        except Exception:
            pass


def self_test() -> None:
    """Run a minimal self‑test to verify core functionality."""
    with tempfile.TemporaryDirectory(prefix="yara_forge_selftest_") as td:
        td_path = Path(td)

        # Create a simple YARA rule
        rule_content = """
rule DummyRule {
    strings:
        $a = "test"
    condition:
        $a
}
"""
        rule_path = td_path / "dummy.yar"
        rule_path.write_text(rule_content)

        # Create a sample file that matches the rule
        sample_path = td_path / "sample.bin"
        sample_path.write_bytes(b"This is a test payload.")

        # Prepare output path
        out_path = td_path / "report.json"

        # Execute processing
        try:
            process_inputs(
                rules_path=rule_path,
                sample_paths=[sample_path],
                urls=[],
                output_path=out_path
            )
        except Exception as e:
            print(f"Self‑test failed during processing: {e}", file=sys.stderr)
            sys.exit(1)

        # Validate the report: the rule has to arrive as a finding, not only as a
        # key in results.
        passed = False
        reason = ""
        try:
            report = json.loads(out_path.read_text())
            matched = [f for f in report.get("findings", [])
                       if isinstance(f, dict) and "DummyRule" in str(f.get("title"))]
            passed = (report["tool"] == TOOL_NAME and report["status"] == "completed"
                      and bool(matched))
            if not passed:
                reason = ("report shape was tool=%s status=%s findings=%d"
                          % (report.get("tool"), report.get("status"),
                             len(report.get("findings") or [])))
        except Exception as e:
            reason = "the report could not be read: %s" % e

        print(json.dumps(_contract.report(
            tool=TOOL_NAME,
            target="local fixtures",
            status="self-test passed" if passed else "self-test failed",
            summary="Self-test %s: a fixture rule matched a fixture sample and arrived as a "
                    "finding." % ("passed" if passed else "failed"),
            findings=[],
            results={"passed": passed},
            diagnostics=[] if passed else [{"check": "self_test", "message": reason}],
            error=None if passed else reason,
            extra={"version": VERSION, "technologies": ["YARA"]},
        ), indent=2))
        sys.exit(0 if passed else 1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="YARA rule tester – validates rules, scans samples, and produces a standardized JSON report."
    )
    parser.add_argument("--rules", type=Path, required=False,
                        help="Path to a YARA rule file.")
    parser.add_argument("--samples", type=Path, nargs="*",
                        help="Local sample files or directories to scan.")
    parser.add_argument("--url", type=str, action="append",
                        help="Remote sample URL to download and scan. Can be repeated.")
    parser.add_argument("--output", type=Path, default=Path("yara_report.json"),
                        help="File to write the JSON report.")
    parser.add_argument("--self-test", action="store_true",
                        help="Run internal self‑test and exit.")
    return parser.parse_args()


def expand_paths(paths: List[Path]) -> List[Path]:
    """Expand directories into contained files, ignoring non‑regular files."""
    expanded = []
    for p in paths:
        if not p.exists():
            continue
        if p.is_file():
            expanded.append(p)
        elif p.is_dir():
            expanded.extend([f for f in p.rglob("*") if f.is_file()])
    return expanded


def main() -> None:
    args = parse_args()

    if args.self_test:
        self_test()
        return

    if not args.rules:
        print(json.dumps(_contract.not_checked(
            tool=TOOL_NAME, target=None, reason="no rules file was given",
            check="input"), indent=2))
        sys.exit(1)

    sample_paths = []
    if args.samples:
        sample_paths = expand_paths(args.samples)

    urls = args.url if args.url else []

    if not sample_paths and not urls:
        print(json.dumps(_contract.not_checked(
            tool=TOOL_NAME, target=None,
            reason="no samples were given, so there was nothing to scan",
            check="input"), indent=2))
        sys.exit(1)

    try:
        process_inputs(
            rules_path=args.rules,
            sample_paths=sample_paths,
            urls=urls,
            output_path=args.output
        )
        print("Report written to %s" % args.output, file=sys.stderr)
    except Exception as e:
        print(f"Fatal error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
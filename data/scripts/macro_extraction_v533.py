# CATEGORY: Malware
import argparse
import hashlib
import json
import sys
import time
import tempfile
from pathlib import Path

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()


try:
    import requests
except ImportError:
    print(json.dumps({
        "tool": "macro_extractor",
        "version": "1.0",
        "target": "",
        "status": "error",
        "findings": ["Missing required library: requests"],
        "results": {}
    }))
    sys.exit(1)

try:
    from oletools.olevba import VBA_Parser, TYPE_OLE, TYPE_OpenXML, TYPE_Word2003_XML
except ImportError:
    print(json.dumps({
        "tool": "macro_extractor",
        "version": "1.0",
        "target": "",
        "status": "error",
        "findings": ["Missing required library: oletools"],
        "results": {}
    }))
    sys.exit(1)


TOOL_NAME = "macro_extractor"
VERSION = "1.0"
SLEEP_INTERVAL = 0.5
VIRUSTOTAL_API = "https://www.virustotal.com/api/v3/files"


def compute_sha256(file_path: Path) -> str:
    """Compute SHA256 hash of a file."""
    sha256 = hashlib.sha256()
    try:
        with file_path.open("rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
    except Exception as e:
        return ""
    return sha256.hexdigest()


def extract_macros(file_path: Path):
    """Extract VBA macros using oletools."""
    findings = []
    macros = []
    try:
        parser = VBA_Parser(str(file_path))
    except Exception as e:
        findings.append(f"Failed to open file with VBA_Parser: {e}")
        return findings, macros

    if not parser.detect_vba_macros():
        findings.append("No VBA macros detected.")
        parser.close()
        return findings, macros

    try:
        for (filename, stream_path, vba_filename, vba_code) in parser.extract_all_macros():
            macros.append({
                "filename": filename,
                "stream_path": stream_path,
                "vba_filename": vba_filename,
                "code": vba_code
            })
        findings.append(f"Extracted {len(macros)} macro(s).")
    except Exception as e:
        findings.append(f"Error during macro extraction: {e}")
    finally:
        parser.close()
    return findings, macros


def analyze_macro_code(code: str):
    """Simple static analysis for suspicious patterns."""
    suspicious = []
    indicators = [
        "AutoOpen", "AutoExec", "Shell", "CreateObject", "WScript.Shell",
        "Environ", "URLDownloadToFile", "FileSystemObject", "Execute", "Eval"
    ]
    for indicator in indicators:
        if indicator.lower() in code.lower():
            suspicious.append(indicator)
    return suspicious


def query_virustotal(file_hash: str):
    """Query VirusTotal for a file hash (if API key provided via env)."""
    api_key = ""  # Insert your VirusTotal API key here or read from env
    if not api_key:
        return {"error": "VirusTotal API key not configured."}
    headers = {"x-apikey": api_key}
    url = f"{VIRUSTOTAL_API}/{file_hash}"
    try:
        response = requests.get(url, headers=headers, timeout=10)
        time.sleep(SLEEP_INTERVAL)
        if response.status_code == 200:
            return response.json()
        else:
            return {"error": f"VT returned status {response.status_code}"}
    except Exception as e:
        return {"error": f"Exception during VT query: {e}"}


def build_output(target: str, status: str, findings, results, diagnostics=None):
    """The report. Findings are dicts; a bare sentence is a diagnostic.

    Everything this tool knew arrived as sentences - "No VBA macros detected",
    "Extracted 2 macro(s)", "Target path is not a file" - so a document with an
    auto-running macro and a clean one produced the same shape of report.
    """
    described = [item for item in (findings or []) if isinstance(item, dict)]
    diagnostics = list(diagnostics or [])
    for item in findings or []:
        if not isinstance(item, dict):
            diagnostics.append({"check": "macro", "message": str(item)})
    payload = _contract.report(
        tool=TOOL_NAME,
        target=target,
        status=status,
        findings=described,
        results=results,
        diagnostics=diagnostics,
        error=(diagnostics[0]["message"] if status == "not_checked" and diagnostics else None),
        extra={"version": VERSION},
    )
    print(json.dumps(payload, indent=2))


def process_file(file_path: Path):
    findings = []
    results = {}

    if not file_path.is_file():
        build_output(str(file_path), "not_checked", [], results,
                     [{"check": "input", "message": "target path is not a file"}])
        return

    sha256 = compute_sha256(file_path)
    if not sha256:
        build_output(str(file_path), "not_checked", [], results,
                     [{"check": "hash", "message": "the file could not be read for hashing"}])
        return
    results["sha256"] = sha256

    macro_findings, macros = extract_macros(file_path)
    diagnostics = []
    for message in macro_findings:
        # "No VBA macros detected" and "Extracted 2 macro(s)" are states, not issues.
        diagnostics.append({"check": "extraction", "message": message})
    # The macro source itself is the biggest thing this tool prints, and it is
    # code from an untrusted document. It goes in capped, with a count.
    trimmed = []
    for macro in macros:
        code, note = _contract.cap_text(macro.get("code") or "", 2000)
        trimmed.append({"filename": macro.get("filename"),
                        "vba_filename": macro.get("vba_filename"),
                        "stream_path": macro.get("stream_path"),
                        "code": code, "code_note": note})
    results["macros"] = trimmed
    results["macro_count"] = len(macros)

    suspicious_indicators = []
    for macro in macros:
        suspicious = analyze_macro_code(macro["code"])
        if suspicious:
            suspicious_indicators.append({
                "vba_filename": macro["vba_filename"],
                "indicators": suspicious
            })
    if suspicious_indicators:
        for item in suspicious_indicators:
            findings.append(_contract.finding(
                title="Macro in %s uses %s" % (item["vba_filename"],
                                               ", ".join(item["indicators"])),
                severity="high",
                kind="suspicious_macro",
                detail="the VBA code references %s" % ", ".join(item["indicators"]),
                checked="extracted the macro from %s and matched the indicator list"
                        % file_path,
                evidence_items=[_contract.evidence(
                    "source", item["vba_filename"], ", ".join(item["indicators"]))],
                why_it_matters="AutoOpen plus a shell or download call is how a document "
                               "runs code the moment it is opened.",
                remediation="Do not open it; if it is yours, remove the macro and re-issue "
                            "the document.",
            ))
        results["suspicious"] = suspicious_indicators

    vt_result = query_virustotal(sha256)
    results["virustotal"] = vt_result
    if isinstance(vt_result, dict) and vt_result.get("error"):
        diagnostics.append({"check": "virustotal", "message": vt_result["error"]})

    build_output(str(file_path), "completed", findings, results, diagnostics)


def self_test():
    """Offline: the detection logic, on VBA that does what a dropper does.

    The old self-test wrote an OLE magic header and a comment saying extraction
    "will likely fail", then printed whatever came out - so it could not fail and
    proved nothing.
    """
    sample_vba = """
    Sub AutoOpen()
        Dim x As Object
        Set x = CreateObject("WScript.Shell")
        x.Run "calc.exe"
    End Sub
    """
    indicators = analyze_macro_code(sample_vba)
    clean = analyze_macro_code("Sub Hello()\n  MsgBox \"hi\"\nEnd Sub\n")
    passed = ("AutoOpen" in indicators and "CreateObject" in indicators
              and "WScript.Shell" in indicators and not clean)
    findings = []
    if indicators:
        findings.append(_contract.finding(
            title="Macro in fixture.bas uses %s" % ", ".join(indicators),
            severity="high",
            kind="suspicious_macro",
            detail="the VBA code references %s" % ", ".join(indicators),
            checked="ran the indicator list over the fixture macro",
            evidence_items=[_contract.evidence("source", "fixture.bas",
                                               ", ".join(indicators))],
            why_it_matters="AutoOpen plus a shell call is how a document runs code the "
                           "moment it is opened.",
            remediation="Do not open it.",
        ))
    build_output("local fixtures",
                 "self-test passed" if passed else "self-test failed",
                 findings, {"indicators": indicators, "clean_indicators": clean})
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description="Macro extraction and analysis tool")
    parser.add_argument("target", nargs="?", help="Path to the Office document")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    if not args.target:
        build_output("", "not_checked", [], {},
                     [{"check": "input", "message": "no target file was given"}])
        return

    process_file(Path(args.target))


if __name__ == "__main__":
    main()
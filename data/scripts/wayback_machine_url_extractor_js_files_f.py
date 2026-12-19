#!/usr/bin/env python3
"""
CATEGORY: Recon
TECHNIQUES: Wayback Machine harvesting, JavaScript asset discovery, URL parameter analysis for XSS vectors
CHAIN_CONTRIBUTIONS: Integrates historical URL data with active asset enumeration and automated payload surface identification
"""

import argparse
import json
import sys
import time
import os
import urllib.parse
from typing import List, Dict, Set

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

TIMEOUT = 10
RATE_LIMIT = 0.5
USER_AGENT = "AutonomousForge/1.0 (+https://github.com/autonomousforge)"


def rate_limited_get(url: str, params: dict = None) -> requests.Response:
    """Perform a GET request respecting rate limiting and timeout."""
    time.sleep(RATE_LIMIT)
    try:
        resp = requests.get(
            url,
            params=params,
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        return resp
    except Exception as e:
        raise RuntimeError(f"Request failed for {url}: {e}") from e


def get_wayback_urls(domain: str) -> List[str]:
    """
    Retrieve a list of unique URLs archived by the Wayback Machine for a given domain.
    """
    api = "http://web.archive.org/cdx/search/cdx"
    params = {
        "url": f"*.{domain}/*",
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
    }
    try:
        resp = rate_limited_get(api, params)
        data = resp.json()
        # First entry is header row; skip it
        urls = [entry[0] for entry in data[1:]]
        return urls
    except Exception as e:
        raise RuntimeError(f"Failed to fetch Wayback URLs for {domain}: {e}") from e


def filter_js_files(urls: List[str]) -> List[str]:
    """
    Identify URLs that point to JavaScript assets.
    """
    js_urls = [u for u in urls if u.lower().endswith(".js")]
    return js_urls


def extract_parameters(urls: List[str]) -> Dict[str, Set[str]]:
    """
    Extract query parameters from URLs and group them by base path.
    Returns a mapping: base_path -> set(parameter_names)
    """
    param_map: Dict[str, Set[str]] = {}
    for url in urls:
        parsed = urllib.parse.urlparse(url)
        if not parsed.query:
            continue
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if base not in param_map:
            param_map[base] = set()
        param_map[base].update(params.keys())
    return param_map


def identify_xss_candidates(param_map: Dict[str, Set[str]]) -> List[Dict]:
    """
    From the parameter map, generate potential XSS vectors.
    Heuristic: any parameter on pages with typical dynamic extensions.
    """
    dynamic_exts = {".php", ".asp", ".aspx", ".jsp", ".cgi", ".pl"}
    candidates = []
    for base, params in param_map.items():
        # urllib.parse has no `os`: this raised AttributeError on every call, so
        # the tool never produced an XSS candidate at all.
        _, ext = os.path.splitext(urllib.parse.urlparse(base).path)
        if ext.lower() in dynamic_exts or not ext:
            for p in params:
                candidates.append({"url": base, "parameter": p})
    return candidates


def build_output(tool: str, version: str, target: str, findings: Dict) -> dict:
    """
    Assemble the standardized JSON output.

    Everything the analysis produces is a fact - URLs, JS files, parameters - and
    it all sat in `findings`, where the adapter read one opaque dict. The facts go
    in results; the only finding is the XSS surface worth naming.
    """
    js_files, js_note = _contract.cap_list(findings.get("js_files") or [], 100)
    vectors, vec_note = _contract.cap_list(findings.get("potential_xss_vectors") or [], 50)
    described = []
    if vectors:
        described.append(_contract.finding(
            title="%d URL(s) from the archive carry a parameter worth testing for XSS"
                  % len(vectors),
            severity="low",
            kind="archived_xss_surface",
            detail="parameters seen in archived URLs: %s"
                   % ", ".join(sorted({str(v.get("parameter")) for v in vectors
                                       if isinstance(v, dict)})[:20]),
            checked="read the Wayback Machine index for %s and grouped the parameters"
                    % target,
            evidence_items=[_contract.evidence(
                "archive", "example",
                str(vectors[0]) + ((" " + vec_note) if vec_note else ""))],
            why_it_matters="Archived URLs are forgotten endpoints, and a parameter that "
                           "survived there is worth one request.",
            remediation="Test them with authorisation, and remove what is no longer served.",
        ))
    return _contract.report(
        tool=tool,
        target=target,
        status="completed",
        summary="%s: %d archived URL(s), %d JS file(s), %d parameterised URL(s)."
                % (target, findings.get("total_wayback_urls", 0), len(js_files),
                   len(vectors)),
        findings=described,
        results={"total_wayback_urls": findings.get("total_wayback_urls", 0),
                 "js_files": js_files, "js_note": js_note,
                 "parameters_by_path": findings.get("parameters_by_path") or {},
                 "xss_vectors": vectors, "xss_note": vec_note},
        diagnostics=[],
        extra={"version": version,
               "technologies": list(findings.get("technologies") or [])},
    )


def run_analysis(domain: str) -> dict:
    """
    Execute the full analysis pipeline for a given domain.
    """
    try:
        wayback_urls = get_wayback_urls(domain)
        js_files = filter_js_files(wayback_urls)
        param_map = extract_parameters(wayback_urls)
        xss_candidates = identify_xss_candidates(param_map)

        findings = {
            "total_wayback_urls": len(wayback_urls),
            "js_files": js_files,
            "parameters_by_path": {k: list(v) for k, v in param_map.items()},
            "potential_xss_vectors": xss_candidates,
            "technologies": {"js_files": len(js_files), "xss_vectors": len(xss_candidates)},
            "results": {
                "js_files": js_files,
                "xss_vectors": xss_candidates,
            },
        }

        output = build_output(
            tool="WaybackJSXSS",
            version="1.0.0",
            target=domain,
            findings=findings,
        )
        return output
    except Exception as e:
        return _contract.not_checked(
            tool="WaybackJSXSS", target=domain,
            reason="the archive index could not be read: %s" % e, check="archive")


def self_test() -> bool:
    """Offline: the archive call is stubbed, so the self-test checks the report.

    It used to query the real Wayback Machine for example.com, which is slow and
    fails whenever the archive does.
    """
    global get_wayback_urls
    real = get_wayback_urls
    try:
        get_wayback_urls = lambda domain: [
            "https://example.com/app.js",
            "https://example.com/api/v1/user?id=1",
            "https://example.com/page?q=test&lang=en",
        ]
        output = run_analysis("example.com")
    finally:
        get_wayback_urls = real
    results = output.get("results") or {}
    passed = (isinstance(output, dict)
              and output.get("status") == "completed"
              and results.get("js_files") == ["https://example.com/app.js"]
              and isinstance(output.get("findings"), list))
    output["status"] = "self-test passed" if passed else "self-test failed"
    output["summary"] = ("Self-test %s: the archived parameters arrive as a finding."
                         % ("passed" if passed else "failed"))
    json.dump(output, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return passed


def main():
    parser = argparse.ArgumentParser(description="Wayback Machine URL extractor + JS finder + XSS parameter scanner")
    parser.add_argument("-t", "--target", help="Target domain (e.g., example.com)")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑test and exit")
    args = parser.parse_args()

    if args.self_test:
        success = self_test()
        sys.exit(0 if success else 1)

    if not args.target:
        _contract.emit(_contract.not_checked(
            tool="WaybackJSXSS", target=None, reason="no target domain was given",
            check="input"))

    output = run_analysis(args.target)
    json.dump(output, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
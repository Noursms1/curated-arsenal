# CATEGORY: Recon
"""Cloud storage recon: the bucket names a domain suggests, and whether they are public.

The first version put its own failures in ``findings`` as strings ("Network
error for https://... : Max retries exceeded ..."), exited 0 and reported
``status: completed``. A reader who trusted it read nine network failures as
nine results, and only the engine's failure-marker filter kept them out of the
report. This version keeps the two apart:

    findings     what was observed about a candidate name
    diagnostics  a check that could not be made, and why

A bucket that answers 200 is a finding. A bucket that answers 403 is a
non-finding, recorded as such. A request that never completed is a diagnostic
and never a finding, whatever the reason.
"""
import argparse
import json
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

TOOL_NAME = "CloudRecon"
VERSION = "1.1.0"

PROVIDERS = {
    "aws_s3": ("https://{name}.s3.amazonaws.com", "S3 bucket"),
    "azure_blob": ("https://{name}.blob.core.windows.net/?restype=container&comp=list",
                   "Azure storage account"),
    "gcp_storage": ("https://storage.googleapis.com/{name}", "GCP bucket"),
}

# The candidate names each provider gets, derived from the target. Fixed, so the
# output cannot grow with what a provider answers.
SUFFIXES = {
    "aws_s3": ("", "-logs", "-backup"),
    "azure_blob": ("", "storage", "account"),
    "gcp_storage": ("", "-data", "-static"),
}

REQUEST_TIMEOUT = 10


def candidates(target):
    """Every candidate name this tool will try, and which provider it belongs to."""
    out = []
    for provider, suffixes in SUFFIXES.items():
        for suffix in suffixes:
            out.append((provider, "%s%s" % (target, suffix)))
    return out


class CloudRecon:
    def __init__(self, target, session=None):
        self.target = target
        self.findings = []
        self.diagnostics = []
        self.results = {}
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": "CloudRecon/1.1"})

    def _request(self, method, url):
        """One request. A failure is returned, never recorded as a finding."""
        try:
            resp = self.session.request(method, url, timeout=REQUEST_TIMEOUT)
            time.sleep(0.2)
            return resp, None
        except requests.RequestException as exc:
            return None, "%s: %s" % (type(exc).__name__, exc)

    def _check(self, provider, name):
        template, label = PROVIDERS[provider]
        url = template.format(name=name)
        resp, error = self._request("GET", url)
        if error:
            self.diagnostics.append({
                "check": "%s:%s" % (provider, name),
                "message": "%s could not be asked: %s" % (url, error),
            })
            return {"public": None, "status_code": None, "checked": False}
        status = resp.status_code
        if status == 200:
            self.findings.append({
                "title": "%s is public: %s" % (label, name),
                "severity": "high",
                "confidence": "certain",
                "kind": "public_cloud_storage",
                "detail": "%s answered 200 without credentials" % url,
                "evidence": [{"kind": "request", "label": url,
                              "excerpt": "HTTP %d" % status}],
                "why_it_matters": ("A storage container that answers anonymously exposes "
                                   "whatever it holds, and it is reached directly rather "
                                   "than through the edge."),
                "remediation": "Restrict the container to authenticated access, or confirm "
                               "the contents are meant to be public.",
            })
            return {"public": True, "status_code": status, "checked": True}
        # 403 and 404 both mean "not public". Anything else is not a clean answer
        # and is recorded as such rather than folded into "not public".
        if status in (403, 404):
            return {"public": False, "status_code": status, "checked": True}
        self.diagnostics.append({
            "check": "%s:%s" % (provider, name),
            "message": "%s answered HTTP %d, which says nothing about public access"
                       % (url, status),
        })
        return {"public": None, "status_code": status, "checked": False}

    def run(self):
        for provider in PROVIDERS:
            self.results[provider] = {}
        for provider, name in candidates(self.target):
            self.results[provider][name] = self._check(provider, name)
        checked = sum(1 for provider in self.results
                      for entry in self.results[provider].values() if entry["checked"])
        total = len(candidates(self.target))
        report = {
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": self.target,
            "status": "completed" if checked else "not_checked",
            "summary": _summary(self.target, total, checked, self.findings,
                                self.diagnostics),
            "findings": self.findings,
            "diagnostics": self.diagnostics,
            "results": self.results,
            "counts": {"candidates": total, "checked": checked,
                       "public": len(self.findings),
                       "not_checked": total - checked},
        }
        if report["status"] == "not_checked":
            # One sentence the engine can lead with, not a JSON line it has to
            # pick out of the raw output.
            report["error"] = (self.diagnostics[0]["message"] if self.diagnostics
                               else "no candidate name could be asked")
        return report


def _summary(target, total, checked, findings, diagnostics):
    if not checked:
        return ("Not checked: none of the %d candidate names for %s could be asked (%d "
                "request(s) failed)." % (total, target, len(diagnostics)))
    public = len(findings)
    if public:
        return ("%d of %d candidate name(s) for %s answered anonymously; %d could not be "
                "asked." % (public, checked, target, len(diagnostics)))
    return ("%d of %d candidate name(s) for %s were asked and none answered anonymously; "
            "%d could not be asked." % (checked, total, target, len(diagnostics)))


def self_test():
    """Exercise the report shape with a stub transport. Contacts nothing."""
    class _Resp:
        status_code = 403

    class _Session:
        headers = {}

        def request(self, method, url, timeout=None):
            return _Resp()

    recon = CloudRecon("example.invalid", session=_Session())
    report = recon.run()
    assert report["findings"] == []
    assert report["counts"]["checked"] == report["counts"]["candidates"]
    print(json.dumps(report, indent=2))
    print("Self-test passed: offline, a 403 is not public and nothing was contacted.",
          file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser(description="Cloud assets reconnaissance tool")
    parser.add_argument("target", nargs="?", help="Target domain or identifier")
    parser.add_argument("--self-test", action="store_true",
                        help="Run an offline self-test and exit")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    if not args.target:
        # An input error is a diagnostic. It used to be a finding string.
        print(json.dumps({
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": None,
            "status": "not_checked",
            "summary": "Not checked: no target was given.",
            "findings": [],
            "diagnostics": [{"check": "input", "message": "No target provided"}],
            "results": {},
            "counts": {"candidates": 0, "checked": 0, "public": 0, "not_checked": 0},
        }, indent=2))
        sys.exit(1)

    report = CloudRecon(args.target).run()
    _contract.add_requests_sent(report)
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()

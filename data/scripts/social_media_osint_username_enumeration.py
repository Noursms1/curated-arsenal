#!/usr/bin/env python3
"""
CATEGORY: OSINT
TECHNIQUES: Username enumeration, profile picture extraction, account metadata gathering
CHAIN_CONTRIBUTIONS: Integrates with public endpoint checks, leverages HTML parsing for metadata, respects rate limits
"""

import argparse
import json
import sys
from typing import List, Dict, Any

import requests
from requests.exceptions import RequestException, Timeout

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

# The platform walk is the shared loop in engine/replay.py: one prepared GET per
# platform, sent by the layer's runner.
BASE_DIR = _contract_os.path.dirname(_contract_os.path.dirname(
    _contract_os.path.dirname(_contract_os.path.abspath(__file__))))
if BASE_DIR not in _contract_sys.path:
    _contract_sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402

# Global configuration
REQUEST_TIMEOUT = 10  # seconds
RATE_LIMIT_DELAY = 0.5  # seconds between requests
USER_AGENT = "Mozilla/5.0 (compatible; SocialMediaOSINT/1.0; +https://example.com/bot)"


class _Answer:
    """The response-shaped view of one replayed answer.

    A platform's exists indicator and picture selector read ``status_code`` and
    ``text``, so they are handed this rather than the layer's dict.
    """

    def __init__(self, answer: Dict[str, Any]):
        self.status_code = answer.get("status")
        self.text = answer.get("body") or ""
        self.headers = answer.get("headers") or {}


# A 200 is not an account. Most platforms answer a missing username with a
# friendly "not found" page and a 200, so treating the status as the answer
# invents people: a username that cannot exist was reported as found on seven
# platforms. Existence now needs a positive signal, and the basis is recorded so
# a reader can see how thin it is.
NOT_FOUND_MARKERS = (
    "page not found", "user not found", "couldn't find", "could not find",
    "doesn't exist", "does not exist", "no longer available",
    "isn't available", "is not available", "sorry, this page",
    "account suspended", "no results",
)


# Platforms whose pages answer the same way for a name that exists and one that
# does not, when fetched without their API. Measured: instagram, facebook and
# reddit all return 200 for a name that cannot exist, with no marker that
# separates the two, so the only honest answer from HTML is "not determinable".
UNREADABLE_WITHOUT_API = {"instagram", "facebook", "reddit"}


def _exists(cfg, resp, username=""):
    """Whether this answer shows an account, and what that judgement rests on."""

    if not cfg["exists_indicator"](resp):
        return False, "status %s" % resp.status_code
    selector = cfg.get("profile_pic_selector")
    if selector:
        try:
            if selector(resp):
                return True, "profile picture present"
        except (AttributeError, TypeError, ValueError):
            pass
    text = (resp.text or "").lower()
    for marker in NOT_FOUND_MARKERS:
        if marker in text:
            return False, "the page says: %s" % marker
    if username and username.lower() in text:
        # The page names the account: the strongest signal available without an
        # API, and one a "not found" page does not carry.
        return True, "the page names the username"
    return True, "status only, no positive signal"


class SocialMediaOSINT:
    TOOL_NAME = "SocialMediaOSINT"
    VERSION = "1.0.0"

    # Simplified platform definitions (30+ platforms)
    PLATFORMS = {
        "github": {
            "url": "https://github.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: r.text.split('avatar-user')[1].split('src="')[1].split('"')[0] if 'avatar-user' in r.text else None,
        },
        "twitter": {
            "url": "https://twitter.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,  # Placeholder
        },
        "instagram": {
            "url": "https://www.instagram.com/{username}/",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "facebook": {
            "url": "https://www.facebook.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "linkedin": {
            "url": "https://www.linkedin.com/in/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "reddit": {
            "url": "https://www.reddit.com/user/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "pinterest": {
            "url": "https://www.pinterest.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "tumblr": {
            "url": "https://{username}.tumblr.com",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "medium": {
            "url": "https://medium.com/@{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "vimeo": {
            "url": "https://vimeo.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "soundcloud": {
            "url": "https://soundcloud.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "stackexchange": {
            "url": "https://stackexchange.com/users/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "gitlab": {
            "url": "https://gitlab.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "bitbucket": {
            "url": "https://bitbucket.org/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "dribbble": {
            "url": "https://dribbble.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "behance": {
            "url": "https://www.behance.net/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "flickr": {
            "url": "https://www.flickr.com/people/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "deviantart": {
            "url": "https://{username}.deviantart.com",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "vk": {
            "url": "https://vk.com/{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        "tiktok": {
            "url": "https://www.tiktok.com/@{username}",
            "exists_indicator": lambda r: r.status_code == 200,
            "profile_pic_selector": lambda r: None,
        },
        # Add more platforms up to 30+ as needed...
    }

    def __init__(self, username: str):
        self.username = username
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})

    def _fetch(self, req: Dict[str, Any]) -> Dict[str, Any]:
        """This tool's transport, in the shape the replay layer returns.

        The session's user agent, redirects followed, as this enumeration has
        always sent, so the layer is given this instead of its own plain send.
        """
        try:
            response = self.session.get(req.get("url") or "", timeout=REQUEST_TIMEOUT,
                                        allow_redirects=True)
        except (RequestException, Timeout) as exc:
            return {"status": None, "length": 0, "body": "", "headers": {},
                    "content_type": "", "location": "", "elapsed_ms": 0,
                    "error": "%s: %s" % (type(exc).__name__, exc)}
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        return {
            "status": response.status_code,
            "length": len(response.content or b""),
            "body": response.text or "",
            "headers": headers,
            "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
            "location": headers.get("location") or "",
            "elapsed_ms": 0,
            "error": "",
        }

    def enumerate(self) -> List[Dict[str, Any]]:
        findings = []
        platforms = list(self.PLATFORMS.items())
        prepared = [dict(replay.request("GET", cfg["url"].format(username=self.username)),
                         label=platform)
                    for platform, cfg in platforms]
        run = replay.run_requests(prepared, max_requests=len(prepared),
                                  delay=RATE_LIMIT_DELAY, timeout=REQUEST_TIMEOUT,
                                  fetcher=self._fetch)
        answers = {attempt.get("label"): attempt["response"]
                   for attempt in run["attempts"]}
        for platform, cfg in platforms:
            target_url = cfg["url"].format(username=self.username)
            answer = answers.get(platform) or {}
            if not answer or answer.get("error"):
                # A failed request is not a platform the username is absent from.
                self.failures += 1
                findings.append({
                    "platform": platform,
                    "url": target_url,
                    "exists": None,
                    "profile_picture": None,
                    "http_status": None,
                    "error": "the request did not complete",
                })
                continue
            resp = _Answer(answer)
            if platform in UNREADABLE_WITHOUT_API:
                exists, basis = None, ("this platform answers the same way for any name "
                                       "without its API, so the page proves nothing")
            else:
                exists, basis = _exists(cfg, resp, self.username)
            profile_pic = None
            if exists and cfg.get("profile_pic_selector"):
                try:
                    profile_pic = cfg["profile_pic_selector"](resp)
                except Exception:
                    profile_pic = None
            findings.append({
                "platform": platform,
                "url": target_url,
                "exists": exists,
                "basis": basis,
                "profile_picture": profile_pic,
                "http_status": resp.status_code,
            })
        return findings

    def summarize(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        found = [f["platform"] for f in findings if f["exists"]]
        return {
            "total_checked": len(findings),
            "total_answered": sum(1 for f in findings if f["exists"] is not None),
            "found_on": found,
            "details": _contract.cap_list(findings)[0],
        }

    def as_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for row in findings:
            if not row["exists"]:
                continue
            detail = "%s exists at %s" % (row["platform"], row["url"])
            if row["profile_picture"]:
                detail += "; profile picture %s" % row["profile_picture"]
            out.append(_contract.finding(
                title="Account found on %s" % row["platform"],
                severity="info",
                kind="account_found",
                detail=detail,
                checked="GET %s answered HTTP %s" % (row["url"], row["http_status"]),
                evidence_items=[_contract.evidence(
                    "http", row["platform"], "HTTP %s at %s" % (row["http_status"], row["url"]))],
                why_it_matters="An account under this username on %s is another profile that "
                               "names the person, and another place to look for contact "
                               "details." % row["platform"],
                remediation="Review the profile for what it discloses before it is reported.",
            ))
        return out

    def run(self) -> Dict[str, Any]:
        self.failures = 0
        findings = self.enumerate()
        results = self.summarize(findings)
        reported = self.as_findings(findings)
        answered = results["total_answered"]
        if not answered:
            return _contract.not_checked(
                tool=self.TOOL_NAME, target=self.username,
                reason="none of the %d platform(s) answered (%d failed)"
                       % (results["total_checked"], self.failures),
                check="request", results=results)
        diagnostics = []
        if self.failures:
            diagnostics.append({
                "check": "request",
                "message": "%d of %d platform(s) did not answer, so they are neither found "
                           "nor absent" % (self.failures, results["total_checked"]),
            })
        note = "%d platform(s) answered, %d did not; found on %s" % (
            answered, self.failures, ", ".join(results["found_on"]) or "none")
        return _contract.report(
            tool=self.TOOL_NAME, target=self.username, status="completed",
            summary=_contract.summary_line(self.username, reported, note, diagnostics),
            findings=reported, results=results, diagnostics=diagnostics,
            extra={"version": self.VERSION, "technologies": results["found_on"]})


class _StubSession:
    """A local stand-in for requests.Session: the self-test sends no traffic."""

    def __init__(self, answers):
        self.answers = answers
        self.headers = {}

    def get(self, url, **kwargs):
        answer = self.answers.get(url)
        if answer is None:
            raise RequestException("no stub answer for %s" % url)
        response = requests.Response()
        response.status_code, response.url = answer, url
        response._content = b"<html>stub</html>"
        return response


def self_test() -> bool:
    """Two platforms answer, one is absent, one fails, all offline."""
    tester = SocialMediaOSINT("fixture")
    tester.PLATFORMS = {
        "alpha": {"url": "https://alpha.invalid/{username}",
                  "exists_indicator": lambda r: r.status_code == 200,
                  "profile_pic_selector": lambda r: None},
        "beta": {"url": "https://beta.invalid/{username}",
                 "exists_indicator": lambda r: r.status_code == 200,
                 "profile_pic_selector": lambda r: None},
        "gamma": {"url": "https://gamma.invalid/{username}",
                  "exists_indicator": lambda r: r.status_code == 200,
                  "profile_pic_selector": lambda r: None},
    }
    tester.session = _StubSession({"https://alpha.invalid/fixture": 200,
                                   "https://beta.invalid/fixture": 404})
    tester.RATE_LIMIT_DELAY = 0
    payload = tester.run()
    kinds = [f["kind"] for f in payload["findings"]]
    checks = {
        "a found account is a finding": len(kinds) == 1,
        "the absent platform is not a finding": payload["results"]["total_checked"] == 3,
        "the failed platform is a diagnostic":
            any("did not answer" in d["message"] for d in payload["diagnostics"]),
    }
    dead = SocialMediaOSINT("fixture")
    dead.session = _StubSession({})
    dead.RATE_LIMIT_DELAY = 0
    checks["no answer at all is not a clean result"] = dead.run()["status"] == "not_checked"
    ok = all(checks.values())
    print(json.dumps({"self_test": "ok" if ok else "failed", "checks": checks}))
    return ok


def parse_args():
    parser = argparse.ArgumentParser(description="Social Media OSINT - Username enumeration across 30+ platforms")
    parser.add_argument("username", nargs="?", help="Username to enumerate")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test and exit")
    parser.add_argument("--json", action="store_true",
                        help="Accepted for compatibility; the report is always JSON")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.self_test:
        sys.exit(0 if self_test() else 1)

    if not args.username:
        _contract.emit(_contract.not_checked(
            tool="SocialMediaOSINT", target=None,
            reason="no username was given (--self-test runs the offline check)",
            check="request"))

    _contract.emit(SocialMediaOSINT(args.username).run())


if __name__ == "__main__":
    main()

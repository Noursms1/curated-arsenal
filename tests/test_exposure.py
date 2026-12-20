"""CORS, exposure and header checks, each proven against a response built to
contain the flaw and against one built not to."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import exposure


class StubResponse:
    def __init__(self, status, headers=None, text=""):
        self.status_code = status
        self.headers = headers or {}
        self.text = text


class StubGet:
    """Returns the response the test chose for each URL, and records what was sent."""

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs.get("headers") or {}))
        page = self.pages.get(url)
        if page is None:
            raise RuntimeError("no page stubbed for %s" % url)
        return StubResponse(*page)


def test_a_reflected_origin_with_credentials_whose_body_differs_is_a_finding():
    class Varies:
        def __init__(self):
            self.calls = []

        def __call__(self, url, **kwargs):
            self.calls.append((url, kwargs.get("headers") or {}))
            if "Origin" in (kwargs.get("headers") or {}):
                return StubResponse(200, {"Access-Control-Allow-Origin": exposure.PROBE_ORIGIN,
                                          "Access-Control-Allow-Credentials": "true"}, '{"email":"me@example"}')
            return StubResponse(200, {}, "sign in")

    record = exposure.check_cors("https://a.example/api", get=Varies())
    assert record["verdict"] == "finding"
    assert record["claim"] == "observed"
    assert "could read this response" in record["inferred"]


def test_a_reflected_origin_without_credentials_asks_a_second_question():
    # Reflection alone is not a finding: the same URL is read again without the
    # Origin header. Here the body is the same both times, so nothing is exposed.
    get = StubGet({"https://a.example/api": (200, {"Access-Control-Allow-Origin": exposure.PROBE_ORIGIN}, "{}")})
    record = exposure.check_cors("https://a.example/api", get=get)
    assert record["verdict"] == "informational"
    assert record["evidence"]["without_origin"]["same_as_with_origin"] is True


def test_no_allow_origin_header_is_clean():
    get = StubGet({"https://a.example/api": (200, {"Content-Type": "application/json"}, "{}")})
    record = exposure.check_cors("https://a.example/api", get=get)
    assert record["verdict"] == "clean"
    assert record["allow_origin"] is None


def test_a_wildcard_with_credentials_is_not_counted_because_browsers_refuse_it():
    get = StubGet({"https://a.example/api": (200, {"Access-Control-Allow-Origin": "*",
                                                  "Access-Control-Allow-Credentials": "true"}, "{}")})
    record = exposure.check_cors("https://a.example/api", get=get)
    assert record["verdict"] == "clean"
    assert "refuse" in record["note"]


def test_an_origin_that_is_allowed_but_is_not_ours_is_not_a_finding():
    get = StubGet({"https://a.example/api": (200, {"Access-Control-Allow-Origin": "https://other.example"}, "{}")})
    record = exposure.check_cors("https://a.example/api", get=get)
    assert record["verdict"] == "clean"


def test_a_git_head_that_is_really_a_ref_is_an_exposure_with_its_hash():
    pages = {"https://a.example/.git/HEAD": (200, {}, "ref: refs/heads/main\n")}
    for path, _ in exposure.EXPOSURE_PATHS[1:]:
        pages["https://a.example" + path] = (404, {}, "not found")
    record = exposure.check_exposure("https://a.example", get=StubGet(pages))
    assert record["verdict"] == "finding"
    assert record["hits"][0]["path"] == "/.git/HEAD"
    assert len(record["hits"][0]["sha256"]) == 64


def test_a_soft_404_page_is_not_an_exposure():
    pages = {"https://a.example" + path: (200, {}, "Sorry, the page you are looking for doesn't exist")
             for path, _ in exposure.EXPOSURE_PATHS}
    record = exposure.check_exposure("https://a.example", get=StubGet(pages))
    assert record["verdict"] == "clean"
    assert len(record["checked"]) == len(exposure.EXPOSURE_PATHS)


def test_a_200_without_the_marker_is_not_counted():
    pages = {"https://a.example" + path: (200, {}, "<html>welcome</html>")
             for path, _ in exposure.EXPOSURE_PATHS}
    record = exposure.check_exposure("https://a.example", get=StubGet(pages))
    assert record["verdict"] == "clean"


def test_the_header_check_reports_absence_and_claims_nothing():
    get = StubGet({"https://a.example/": (200, {"Strict-Transport-Security": "max-age=1"}, "")})
    record = exposure.check_headers("https://a.example/", get=get)
    assert record["verdict"] == "informational"
    assert "strict-transport-security" in record["present"]
    assert "content-security-policy" in record["absent"]
    assert record["inferred"] is None


def test_a_failed_request_is_unproven_not_clean():
    record = exposure.check_cors("https://a.example/api", get=StubGet({}))
    assert record["verdict"] == "unproven"
    assert record["claim"] == "unproven"


def test_the_run_caps_itself_and_counts_each_class():
    get = StubGet({"https://a.example/api": (200, {}, "{}")})
    report = exposure.run(["https://a.example/api", "https://b.example/api"],
                          checks=[exposure.CLASS_HEADERS], get=get, limit=1)
    assert report["urls"] == 1
    assert report["counts"] == {"missing_security_header:informational": 1}


def test_no_check_in_the_module_can_write():
    source = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "engine", "exposure.py")).read()
    for forbidden in ("requests.post", "requests.put", "requests.patch", "requests.delete"):
        assert forbidden not in source
    assert "allow_redirects=False" in source


def test_a_host_that_refuses_the_connection_is_unproven_and_reads_only_one_path():
    class Dead:
        def __init__(self):
            self.calls = []

        def __call__(self, url, **kwargs):
            self.calls.append(url)
            raise ConnectionError("refused")

    get = Dead()
    record = exposure.check_exposure("https://dead.example", get=get)
    assert record["verdict"] == "unproven"
    assert record["claim"] == "unproven"
    assert len(get.calls) == 1
    assert len(record["checked"]) == len(exposure.EXPOSURE_PATHS)


def test_a_single_page_app_answering_at_dot_env_is_not_an_exposure():
    # The exact false positive seen live on 2026-12-20: /.env answered 200 with
    # the app shell, and an "=" anywhere in the body matched the old marker.
    shell = ('<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
             '<link rel="icon" href="/assets/favicon.png"/><script src="/app.js?v=1"></script>')
    pages = {"https://a.example/.env": (200, {}, shell)}
    for path, _ in exposure.EXPOSURE_PATHS:
        if path != "/.env":
            pages["https://a.example" + path] = (404, {}, "not found")
    record = exposure.check_exposure("https://a.example", get=StubGet(pages))
    assert record["verdict"] == "clean"


def test_a_real_dotenv_file_is_still_an_exposure():
    body = "APP_ENV=production\nDB_HOST=db.internal\nSECRET_KEY=abc123\n"
    pages = {"https://a.example/.env": (200, {}, body)}
    for path, _ in exposure.EXPOSURE_PATHS:
        if path != "/.env":
            pages["https://a.example" + path] = (404, {}, "not found")
    record = exposure.check_exposure("https://a.example", get=StubGet(pages))
    assert record["verdict"] == "finding"
    assert record["hits"][0]["path"] == "/.env"


def test_a_reflected_origin_on_a_public_response_is_informational_not_a_finding():
    # t.co on 2026-12-20: reflects any origin, no credentials, same body without one.
    page = (200, {"Access-Control-Allow-Origin": exposure.PROBE_ORIGIN}, "<html>t.co / X</html>")

    class Same(StubGet):
        def __call__(self, url, **kwargs):
            self.calls.append((url, kwargs.get("headers") or {}))
            return StubResponse(*page)

    record = exposure.check_cors("https://t.co/", get=Same({}))
    assert record["verdict"] == "informational"
    assert record["evidence"]["without_origin"]["same_as_with_origin"] is True


def test_a_reflected_origin_whose_body_changes_without_it_is_a_finding():
    class Varies:
        def __init__(self):
            self.calls = []

        def __call__(self, url, **kwargs):
            self.calls.append((url, kwargs.get("headers") or {}))
            if "Origin" in (kwargs.get("headers") or {}):
                return StubResponse(200, {"Access-Control-Allow-Origin": exposure.PROBE_ORIGIN}, "private data for you")
            return StubResponse(200, {}, "sign in")

    record = exposure.check_cors("https://a.example/me", get=Varies())
    assert record["verdict"] == "finding"
    assert record["evidence"]["without_origin"]["same_as_with_origin"] is False


def test_a_page_served_at_svn_entries_is_not_an_exposure():
    # The Ubiquiti community page on 2026-12-20 matched "svn" in its own markup.
    page = ('<!doctype html><html lang="en"><head><title>Ubiquiti Community</title>'
            '<meta charset="utf-8"/></head><body>svn</body></html>')
    pages = {"https://a.example/.svn/entries": (200, {}, page)}
    for path, _ in exposure.EXPOSURE_PATHS:
        if path != "/.svn/entries":
            pages["https://a.example" + path] = (404, {}, "not found")
    record = exposure.check_exposure("https://a.example", get=StubGet(pages))
    assert record["verdict"] == "clean"


def test_a_real_svn_entries_file_is_still_an_exposure():
    body = "10\n\ndir\n1234\n1700000000\n"
    pages = {"https://a.example/.svn/entries": (200, {}, body)}
    for path, _ in exposure.EXPOSURE_PATHS:
        if path != "/.svn/entries":
            pages["https://a.example" + path] = (404, {}, "not found")
    record = exposure.check_exposure("https://a.example", get=StubGet(pages))
    assert record["verdict"] == "finding"


def test_a_page_that_varies_on_its_own_does_not_make_a_cors_finding():
    # x.com on 2026-12-20: the body differs between two requests with no origin,
    # so the difference cannot be attributed to the reflection.
    class Noisy:
        def __init__(self):
            self.n = 0

        def __call__(self, url, **kwargs):
            self.n += 1
            hdrs = kwargs.get("headers") or {}
            if "Origin" in hdrs:
                return StubResponse(200, {"Access-Control-Allow-Origin": exposure.PROBE_ORIGIN}, "page %d" % self.n)
            return StubResponse(200, {}, "page %d" % self.n)

    record = exposure.check_cors("https://x.example/", get=Noisy())
    assert record["verdict"] == "informational"
    assert record["evidence"]["without_origin"]["stable_between_identical_requests"] is False


def test_credentials_plus_reflection_on_a_public_body_is_a_candidate_not_a_finding():
    # tequila.kiwi.com on 2026-12-20: any origin reflected, credentials allowed,
    # and the same public landing page with or without an origin.
    page = (200, {"Access-Control-Allow-Origin": exposure.PROBE_ORIGIN,
                  "Access-Control-Allow-Credentials": "true"}, "<html>public</html>")

    class Same(StubGet):
        def __call__(self, url, **kwargs):
            self.calls.append((url, kwargs.get("headers") or {}))
            hdrs = dict(page[1]) if "Origin" in (kwargs.get("headers") or {}) else {}
            return StubResponse(200, hdrs, page[2])

    record = exposure.check_cors("https://tequila.example/", get=Same({}))
    assert record["verdict"] == "candidate"
    assert "authenticated path" in record["note"]

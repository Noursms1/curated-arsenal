"""The same defect in the other two redirect tools, held down.

The advanced tool called any Location containing the payload a finding. So did these two,
and one of them called a body mentioning the payload a finding as well. All three now read
the destination host.
"""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / "data" / "scripts" / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = _load("open_redirect_checker", "open_redirect_checker.py")
v1 = _load("open_redirect_v1", "open_redirect_v1.py")


class FakeResponse:
    def __init__(self, url="", location="", text=""):
        self.url = url
        self.text = text
        self.headers = {"Location": location} if location else {}


def test_checker_ignores_a_same_host_location_carrying_the_payload():
    url = "https://help.example/?url=//example.org/"
    assert checker.off_site_location(url, "//example.org/",
                                     "https://help.example/en/?url=//example.org/") is False


def test_checker_sees_an_off_site_location():
    url = "https://help.example/?url=//example.org/"
    assert checker.off_site_location(url, "//example.org/", "https://example.org/x") is True


def test_v1_ignores_the_final_url_when_it_is_the_same_host():
    url = "https://help.example/?url=//example.org/"
    response = FakeResponse(url="https://help.example/en/?url=//example.org/")
    assert v1.is_open_redirect(response, "//example.org/", start_url=url) is False


def test_v1_sees_a_redirect_to_the_payload_host():
    url = "https://help.example/?url=//example.org/"
    response = FakeResponse(url="https://example.org/landing")
    assert v1.is_open_redirect(response, "//example.org/", start_url=url) is True


def test_v1_no_longer_calls_a_body_mention_a_redirect():
    url = "https://help.example/?url=//example.org/"
    response = FakeResponse(text="<p>you asked for //example.org/</p>")
    assert v1.is_open_redirect(response, "//example.org/", start_url=url) is False

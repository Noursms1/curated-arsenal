"""A redirect is off-site only when the Location names another host.

The tool used to call any Location that contained the payload a finding. A locale
redirect that carries the parameter along - `/?return_to=//example.org/` answering
`Location: /en/?return_to=//example.org/` - contains it twice and sends the browser
nowhere. It was recorded as a vulnerable open redirect on a live target before the
evidence was read.
"""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SPEC = importlib.util.spec_from_file_location(
    "open_redirect_tool",
    ROOT / "data" / "scripts" / "open_redirect_advanced_30_bypass_payload.py",
)
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


def _attempt(payload, location, status=302, url="https://help.example/?return_to=x"):
    return {"payload": payload, "url": url,
            "response": {"status": status, "location": location, "error": None}}


def test_a_same_host_location_that_carries_the_payload_is_not_a_redirect():
    verdict = tool.verdict_for(_attempt(
        "//example.org/", "https://help.example/en/?return_to=//example.org/"))
    assert verdict["redirected"] is True
    assert verdict["vulnerable"] is False


def test_a_relative_location_is_not_a_redirect():
    verdict = tool.verdict_for(_attempt("//example.org/", "/en/?return_to=//example.org/"))
    assert verdict["vulnerable"] is False


def test_a_location_on_the_payload_host_is_a_redirect():
    verdict = tool.verdict_for(_attempt("//example.org/", "https://example.org/landing"))
    assert verdict["vulnerable"] is True


def test_a_location_on_a_lookalike_host_is_not_the_payload_host():
    verdict = tool.verdict_for(_attempt("//example.org/", "https://example.org.evil.test/"))
    assert verdict["vulnerable"] is False

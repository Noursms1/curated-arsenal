"""Both sides of the comparison have to be captured the same way.

The payload answers came back through the replay transport, which caps a body at
`replay.BODY_LIMIT`; the baseline came from the tool's own request, uncapped. A page larger
than the cap therefore differed from itself by the missing tail on every payload, and two
live documentation pages were reported as boolean SQL injection for that reason alone.
"""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine import replay  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "sqli_tool", ROOT / "data" / "scripts" / "sql_injection_error_based_time_based_boo.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


class _Resp:
    def __init__(self, text, status=200):
        self.text = text
        self.status_code = status
        self.headers = {"content-type": "text/html"}
        self.elapsed = type("E", (), {"total_seconds": lambda self: 0.05})()


class _Session:
    """A server that ignores the parameter and answers one long page, every time."""

    headers = {}

    def __init__(self, page):
        self.page = page

    def get(self, url, **kwargs):
        return _Resp(self.page)


def test_a_long_page_that_ignores_the_parameter_is_not_an_injection():
    page = "<html><body>" + ("documentation text about the product. " * 900) + "</body></html>"
    assert len(page) > replay.BODY_LIMIT, "the fixture has to be larger than the cap"
    scanner = tool.SQLiScanner("https://docs.example/?q=arsenal", session=_Session(page))
    report = scanner.detect()
    assert report["findings"] == [], report["findings"]
    assert report["status"] == "completed"


def test_the_self_test_still_finds_its_planted_boolean_signal():
    # The positive control: a page that really does answer differently must still fire.
    assert tool.self_test() == 0

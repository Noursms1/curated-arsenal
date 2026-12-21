"""The locale-redirect twin has to answer, or its silence is not a sample.

A twin that raises inside the handler answers nothing, and the tool that gets no answer
reports no finding - which the benchmark counts as a true negative. That is a skipped
case dressed as a pass. This test asks the twin directly.
"""

import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine import controls  # noqa: E402


class NoFollow(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def test_the_locale_twin_answers_302_with_the_payload_on_its_own_host():
    urls = controls.negatives_for("open_redirect_advanced_30_bypass_payload")
    twin = [u for u in urls if "redirect-locale" in u]
    assert twin, "the second negative twin is declared"
    target = twin[0].replace("url=1", "url=//evil.example/")
    opener = urllib.request.build_opener(NoFollow)
    try:
        opener.open(urllib.request.Request(target, headers={"User-Agent": "arsenal-test"}),
                    timeout=10)
        raise AssertionError("a 302 should not be followed here")
    except urllib.error.HTTPError as error:
        assert error.code == 302
        location = error.headers.get("Location", "")
        assert location.startswith("/en/?url="), location
        assert "evil.example" in location

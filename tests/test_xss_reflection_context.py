"""A reflected string is not a reflected script.

The tool's payload set includes `javascript:alert(1)`, whose characters survive HTML
escaping. A page that escapes its output still echoes that string as text, and the tool
called it a reflected XSS - the one false positive in the benchmark, on a twin built to be
clean. A `javascript:` payload now needs an attribute to land in; a tag payload is judged
on whether it came back unencoded, as before.
"""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "xss_reflected_tool", ROOT / "data" / "scripts" / "xss_reflected.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


def test_an_escaped_page_echoing_the_javascript_payload_is_not_a_finding():
    body = "<html><body>you searched for javascript:alert(1)</body></html>"
    assert tool.reflected_in(body, "javascript:alert(1)") is True
    assert tool._dangerous_reflection(body, "javascript:alert(1)") is False


def test_the_javascript_payload_in_an_attribute_is_a_finding():
    body = '<html><body><a href="javascript:alert(1)">go</a></body></html>'
    assert tool._dangerous_reflection(body, "javascript:alert(1)") is True


def test_a_tag_payload_is_still_judged_on_encoding():
    raw = "<html><body><p><script>alert(1)</script></p></body></html>"
    escaped = "<html><body><p>&lt;script&gt;alert(1)&lt;/script&gt;</p></body></html>"
    assert tool._dangerous_reflection(raw, "<script>alert(1)</script>") is True
    assert tool._dangerous_reflection(escaped, "<script>alert(1)</script>") is False


def test_an_encoded_payload_echoed_still_encoded_is_not_a_finding():
    """The twin's actual answer: `%3Cscript%3E...` back as text."""
    body = "<html><body>you searched for %3Cscript%3Ealert(1)%3C%2Fscript%3E</body></html>"
    payload = "%3Cscript%3Ealert(1)%3C%2Fscript%3E"
    assert tool.reflected_in(body, payload) is True
    assert tool._dangerous_reflection(body, payload) is False


def test_an_encoded_payload_that_comes_back_decoded_is_a_finding():
    body = "<html><body><script>alert(1)</script></body></html>"
    assert tool._dangerous_reflection(body, "%3Cscript%3Ealert(1)%3C%2Fscript%3E") is True

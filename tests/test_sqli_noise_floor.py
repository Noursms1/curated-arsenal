# -*- coding: utf-8 -*-
"""A page that varies per request is not a database answering."""
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "scripts",
                    "sql_injection_error_based_time_based_boo.py")


def _tool():
    spec = importlib.util.spec_from_file_location("sqli", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_two_loads_of_one_page_measure_as_no_difference():
    tool = _tool()
    page = "<html><body><input name=csrf value=769e7b8b-6e3d-416b-ada5-f10bac0c74cf>hi</body></html>"
    second = "<html><body><input name=csrf value=11112222-3333-4444-5555-666677778888>hi</body></html>"
    assert tool._difference(tool._normalise(page, "http://h/x?q=1"),
                            tool._normalise(second, "http://h/x?q=1")) == 0.0


def test_an_echoed_value_is_not_a_difference():
    tool = _tool()
    left = "<html>you searched for <script>alert(1)</script></html>"
    right = "<html>you searched for nothing</html>"
    assert tool._difference(tool._normalise(left, "http://h/s?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E"),
                            tool._normalise(right, "http://h/s?q=nothing")) < 0.2


def test_two_different_documents_measure_as_a_large_difference():
    tool = _tool()
    assert tool._difference("<html>error: syntax</html>", "<html>" + "x" * 400 + "</html>") > 0.5


def test_the_floor_is_at_least_the_minimum():
    tool = _tool()
    assert tool.MIN_DIFFERENCE > 0
    assert tool.MAX_DIFFERENCE > tool.MIN_DIFFERENCE

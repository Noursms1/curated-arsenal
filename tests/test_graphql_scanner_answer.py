# -*- coding: utf-8 -*-
"""A target that is not a GraphQL endpoint must not crash the scanner."""
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "scripts",
                    "graphql_security_scanner_introspection_f.py")


def _tool():
    spec = importlib.util.spec_from_file_location("graphql_forge", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_html_from_a_non_graphql_target_is_an_error_not_a_crash():
    tool = _tool()
    answer = tool._answer_json({"body": "<!doctype html><title>nope</title>"})
    assert isinstance(answer, dict) and answer.get("error")


def test_an_empty_body_is_an_error_not_a_crash():
    tool = _tool()
    answer = tool._answer_json({"body": ""})
    assert isinstance(answer, dict) and answer.get("error")


def test_a_json_document_comes_back_whole():
    tool = _tool()
    answer = tool._answer_json({"body": '{"data": {"__schema": {"queryType": null}}}'})
    assert answer.get("data", {}).get("__schema") is not None


def test_a_transport_error_is_passed_through():
    tool = _tool()
    assert tool._answer_json({"error": "timeout"}) == {"error": "timeout"}


def test_a_json_scalar_is_not_mistaken_for_a_document():
    tool = _tool()
    answer = tool._answer_json({"body": "null"})
    assert isinstance(answer, dict) and answer.get("error")

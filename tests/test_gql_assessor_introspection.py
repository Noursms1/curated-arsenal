# -*- coding: utf-8 -*-
"""A GraphQL answer with no schema is not an introspection answer.

The tool reported "GraphQL introspection is enabled, the full schema was returned"
for any response carrying `data`, including `{"__typename": "Query"}` from a server
that had just refused introspection. These tests hold the difference: the schema is
the answer, and anything else is the refusal.
"""
from __future__ import annotations

import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "data", "scripts", "gql_assessor.py")


def load():
    spec = importlib.util.spec_from_file_location("gql_assessor_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_typename_answer_is_not_a_schema(monkeypatch):
    module = load()
    monkeypatch.setattr(module, "_request",
                        lambda url, payload: {"data": {"__typename": "Query"}})
    assert module.run_introspection("http://127.0.0.1/graphql") is None


def test_an_error_answer_is_not_a_schema(monkeypatch):
    module = load()
    monkeypatch.setattr(module, "_request",
                        lambda url, payload: {"errors": [{"message": "introspection is disabled"}]})
    assert module.run_introspection("http://127.0.0.1/graphql") is None


def test_a_schema_answer_is_the_schema(monkeypatch):
    module = load()
    schema = {"__schema": {"queryType": {"name": "Query"}, "types": []}}
    monkeypatch.setattr(module, "_request", lambda url, payload: {"data": schema})
    assert module.run_introspection("http://127.0.0.1/graphql") == schema


def test_the_report_says_the_endpoint_answered_and_refused_instead_of_finding(monkeypatch):
    module = load()
    monkeypatch.setattr(module, "_request",
                        lambda url, payload: {"data": {"__typename": "Query"}})
    report = module.generate_report("http://127.0.0.1/", ["http://127.0.0.1/graphql"],
                                    module.run_introspection("http://127.0.0.1/graphql"), [])
    kinds = [finding.get("kind") for finding in report.get("findings") or []]
    assert "graphql_introspection" not in kinds
    messages = " ".join(str(item.get("message")) for item in report.get("diagnostics") or [])
    assert "no schema" in messages

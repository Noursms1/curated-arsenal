# -*- coding: utf-8 -*-
"""The API-definition reader: it plans, it sends nothing, and it says why not.

The reader lives in data/scripts as a shared module (the leading underscore keeps
the registry from offering it as a tool), so it is loaded here by path.
"""
from __future__ import annotations

import importlib.util
import json
import os

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULE_PATH = os.path.join(BASE_DIR, "data", "scripts", "_api_spec.py")


def _load():
    spec = importlib.util.spec_from_file_location("_api_spec_under_test", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


API = _load()


@pytest.fixture()
def tools():
    with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        return json.load(handle)["tools"]


def openapi_document():
    return {
        "openapi": "3.0.3",
        "info": {"title": "Fixture", "version": "1"},
        "servers": [{"url": "https://api.example.test/v1"}],
        "security": [{"bearer": []}],
        "components": {
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
            "parameters": {
                "PetId": {"name": "petId", "in": "path", "required": True,
                          "schema": {"type": "string"}},
            },
        },
        "paths": {
            "/pets": {
                "get": {"parameters": [{"name": "limit", "in": "query",
                                        "schema": {"type": "integer"}}]},
                "post": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {"name": {"type": "string"}}}}}}},
            },
            "/health": {"get": {"summary": "Liveness"}},
            "/pets/{petId}": {
                "parameters": [{"$ref": "#/components/parameters/PetId"}],
                "get": {"operationId": "getPet"},
            },
        },
    }


# ------------------------------------------------------------------ parsing
def test_an_openapi_document_becomes_one_endpoint_per_operation(tools):
    results, summary = API.build(openapi_document(), "fixture.json", "", tools, 25)
    assert results["format"] == "openapi3"
    assert results["endpoints"] == 4
    assert "4 endpoint(s)" in summary
    assert results["server"] == "https://api.example.test/v1"


def test_a_referenced_parameter_is_resolved(tools):
    results, _ = API.build(openapi_document(), "fixture.json", "", tools, 25)
    assert any(row.get("parameter") == "petId" for row in results["rows"])


def test_a_body_schema_contributes_its_keys(tools):
    """A JSON body key reaches the plan. It may land in `untestable`: no tool in
    the catalogue sends a chosen value in a JSON body, and the map says so rather
    than planning a check that cannot run."""
    results, _ = API.build(openapi_document(), "fixture.json", "", tools, 25)
    seen = [row.get("parameter") for row in results["rows"]]
    seen += [item.get("parameter") for item in results["untestable"]]
    assert "name" in seen


def test_a_postman_collection_is_read(tools):
    collection = {
        "info": {"name": "Fixture",
                 "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "baseUrl", "value": "https://api.example.test"}],
        "item": [
            {"name": "Pets", "item": [
                {"name": "List", "request": {"method": "GET", "url": {
                    "raw": "{{baseUrl}}/pets?limit=5",
                    "query": [{"key": "limit", "value": "5"}]}}},
            ]},
            {"name": "Health", "request": {"method": "GET",
                                           "url": {"raw": "{{baseUrl}}/health"}}},
        ],
    }
    results, _ = API.build(collection, "fixture.postman.json", "", tools, 25)
    assert results["format"] == "postman"
    assert results["endpoints"] == 2
    assert any(row.get("parameter") == "limit" for row in results["rows"])


# ------------------------------------------- coverage with no parameters at all
def test_an_operation_with_no_parameters_still_gets_checks(tools):
    results, _ = API.build(openapi_document(), "fixture.json", "", tools, 25)
    health = [row for row in results["rows"] if row["endpoint"] == "/health"]
    assert len(health) >= 3, health
    assert all(row["tool_id"] for row in health), health
    checks = " ".join(row["check"] for row in health).lower()
    assert "method" in checks
    assert "token" in checks or "auth" in checks


def test_an_api_key_header_is_a_credential_not_an_injection_target(tools):
    document = openapi_document()
    document["components"]["securitySchemes"]["api_key"] = {
        "type": "apiKey", "in": "header", "name": "X-API-Key"}
    document["paths"]["/pets"]["get"]["parameters"].append(
        {"name": "X-API-Key", "in": "header", "schema": {"type": "string"}})
    results, _ = API.build(document, "fixture.json", "", tools, 25)
    assert not [row for row in results["rows"] if row.get("parameter") == "X-API-Key"]


# ------------------------------------------------------- failure is never clean
def test_a_document_that_is_not_a_spec_is_refused():
    with pytest.raises(API.SpecError):
        API.format_of({"hello": "world"})


def test_yaml_says_what_to_do_about_it(tmp_path):
    path = tmp_path / "spec.yaml"
    path.write_text("openapi: 3.0.0\ninfo:\n  title: x\n", encoding="utf-8")
    with pytest.raises(API.SpecError) as failure:
        API.load(str(path))
    assert "YAML" in str(failure.value)


def test_a_spec_with_no_operation_is_refused(tools):
    with pytest.raises(API.SpecError):
        API.build({"openapi": "3.0.0", "info": {"title": "x"}, "paths": {}},
                  "empty.json", "", tools, 25)


def test_a_missing_file_says_so():
    with pytest.raises(API.SpecError) as failure:
        API.load("/nonexistent/spec.json")
    assert "could not read" in str(failure.value)


def test_the_self_test_passes():
    assert API.self_test() is True

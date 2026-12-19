#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Coverage from an API definition. A module, not a tool.

The leading underscore is the catalogue's mark for a shared module: the registry
skips it, so it is not offered as a tool and not counted. The scan pipeline calls
it, and it can be run by hand for a document:

    python data/scripts/_api_spec.py <openapi-or-postman.json> [--base-url URL] [--limit N]

Reads an OpenAPI 3.x document, a Swagger 2.0 document or a Postman 2.x
collection and turns it into coverage: which endpoint, which method, which
parameter, which check, and which tool runs that check.

The rows are built in the shape `engine.sources.whattotest.test_plan` produces,
by calling it: the map owns the shape, the routing from a parameter's shape to a
capability, and the check text, so a row from a spec and a row from a crawled
page are the same row. What this tool adds is the three checks a definition can
ask for even when it declares no parameters at all - the methods an endpoint
answers, the auth it declares, and the content type it declares - because a spec
with no parameters is still a list of endpoints worth testing.

Nothing here sends a request. It reads a file and plans.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
DEFAULT_LIMIT = 25
MAX_PARAMETERS = 40

# A parameter that the definition places in a body is a body key as far as the
# map is concerned; the map already has a rule for what a JSON body key can be
# tested with, and it is not this tool's place to change it.
WHERE = {
    "query": "query", "path": "path", "header": "header", "cookie": "cookie",
    "body": "body", "formData": "body",
}


class SpecError(Exception):
    """The definition could not be read as an API definition."""


# --------------------------------------------------------------------------
# Reading the document
# --------------------------------------------------------------------------
def load(path):
    """The document, with the format named. Raises SpecError with the reason."""
    if path == "-":
        text = sys.stdin.read()
        where = "stdin"
    else:
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError as failure:
            raise SpecError("could not read %s: %s" % (path, failure))
        where = path
    try:
        document = json.loads(text)
    except ValueError as failure:
        # YAML is not in the standard library and this catalogue does not add a
        # dependency for one input format, so say that instead of "invalid JSON".
        if re.search(r"^\s*[a-zA-Z_][\w-]*\s*:", text[:2000], re.MULTILINE):
            raise SpecError(
                "%s looks like YAML, which this tool cannot read: convert it with "
                "`npx swagger-cli bundle -o spec.json spec.yaml` or any YAML-to-JSON "
                "converter, and point the tool at the JSON" % where)
        raise SpecError("%s is not JSON: %s" % (where, failure))
    if not isinstance(document, dict):
        raise SpecError("%s is JSON but not an object" % where)
    return document, where


def format_of(document):
    if document.get("openapi"):
        return "openapi3"
    if str(document.get("swagger") or "").startswith("2"):
        return "swagger2"
    info = document.get("info")
    if isinstance(info, dict) and document.get("item") is not None:
        return "postman"
    if document.get("item") is not None:
        return "postman"
    raise SpecError(
        "not an API definition: no openapi, swagger or Postman collection marker "
        "(found keys: %s)" % ", ".join(sorted(document)[:8]))


def resolve(node, document, seen=None):
    """Follow local $ref pointers. A remote or circular ref is left as it is."""
    seen = seen or set()
    while isinstance(node, dict) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return node
        if ref in seen:
            return {}
        seen.add(ref)
        target = document
        for piece in ref[2:].split("/"):
            piece = piece.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or piece not in target:
                return {}
            target = target[piece]
        node = target
    return node


def server_of(document, kind, override=None):
    """The base URL the definition names, so the plan can say which host."""
    if override:
        return override.rstrip("/")
    if kind == "openapi3":
        servers = document.get("servers") or []
        if isinstance(servers, list) and servers:
            url = str((servers[0] or {}).get("url") or "")
            if url:
                return url.rstrip("/")
    if kind == "swagger2":
        host = str(document.get("host") or "")
        base = str(document.get("basePath") or "")
        schemes = document.get("schemes") or ["https"]
        if host:
            return ("%s://%s%s" % (schemes[0], host, base)).rstrip("/")
    return ""


# --------------------------------------------------------------------------
# OpenAPI 3 / Swagger 2
# --------------------------------------------------------------------------
def schema_parameters(schema, document, where, source):
    """The properties of a body schema, as parameters."""
    schema = resolve(schema, document)
    if not isinstance(schema, dict):
        return []
    found = []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    required = set(schema.get("required") or [])
    for name, spec in properties.items():
        spec = resolve(spec, document)
        found.append({
            "name": str(name),
            "in": where,
            "confidence": "observed",
            "source": source + (" (required)" if name in required else ""),
        })
    return found[:MAX_PARAMETERS]


def parameters_of(operation, path_item, document):
    found, seen = [], set()

    def add(items, source):
        for raw in items or []:
            item = resolve(raw, document)
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            where = WHERE.get(str(item.get("in") or ""), str(item.get("in") or ""))
            if not name or not where or (name, where) in seen:
                continue
            seen.add((name, where))
            found.append({
                "name": str(name),
                "in": where,
                "confidence": "observed",
                "source": source,
            })

    add(path_item.get("parameters"), "the path's parameter list")
    add(operation.get("parameters"), "the operation's parameter list")

    # Swagger 2 puts the body in a parameter; OpenAPI 3 puts it in requestBody.
    for raw in (operation.get("parameters") or []):
        item = resolve(raw, document)
        if isinstance(item, dict) and item.get("in") == "body":
            found.extend(schema_parameters(item.get("schema"), document, "body",
                                           "the body schema"))
    body = resolve(operation.get("requestBody"), document)
    if isinstance(body, dict):
        for media_type, spec in (body.get("content") or {}).items():
            spec = resolve(spec, document)
            found.extend(schema_parameters((spec or {}).get("schema"), document, "body",
                                           "the %s request body" % media_type))
    unique, seen2 = [], set()
    for item in found:
        key = (item["name"], item["in"])
        if key in seen2:
            continue
        seen2.add(key)
        unique.append(item)
    return unique[:MAX_PARAMETERS]


def content_types_of(operation, document):
    body = resolve(operation.get("requestBody"), document)
    if isinstance(body, dict):
        return sorted(str(name) for name in (body.get("content") or {}))
    found = []
    for raw in operation.get("parameters") or []:
        item = resolve(raw, document)
        if isinstance(item, dict) and item.get("in") in ("body", "formData"):
            consumes = operation.get("consumes") or document.get("consumes") or []
            found.extend(str(name) for name in consumes)
            break
    return sorted(set(found))


def security_of(operation, document):
    """The security schemes an operation requires, named."""
    declared = operation.get("security")
    if declared is None:
        declared = document.get("security") or []
    schemes = []
    for requirement in declared or []:
        if isinstance(requirement, dict):
            schemes.extend(str(name) for name in requirement)
    definitions = {}
    if document.get("securityDefinitions"):
        definitions = document["securityDefinitions"]
    components = document.get("components") or {}
    if isinstance(components, dict) and components.get("securitySchemes"):
        definitions = components["securitySchemes"]
    out = []
    for name in schemes:
        spec = resolve(definitions.get(name) or {}, document)
        kind = str(spec.get("type") or "")
        scheme = str(spec.get("scheme") or "")
        if kind == "oauth2":
            out.append({"name": name, "type": "oauth2", "scheme": spec.get("flow") or "oauth2"})
        elif kind == "http":
            out.append({"name": name, "type": "http", "scheme": scheme or "http"})
        elif kind == "apiKey":
            out.append({"name": name, "type": "apiKey",
                        "scheme": str(spec.get("in") or "header")})
        else:
            out.append({"name": name, "type": kind or "unknown", "scheme": scheme})
    return out


def api_key_names(document):
    """The names of the apiKey schemes: a credential, not an input to inject into."""
    definitions = {}
    if isinstance(document.get("securityDefinitions"), dict):
        definitions = document["securityDefinitions"]
    components = document.get("components") or {}
    if isinstance(components, dict) and isinstance(components.get("securitySchemes"), dict):
        definitions = components["securitySchemes"]
    names = set()
    for name, raw in definitions.items():
        spec = resolve(raw, document)
        if isinstance(spec, dict) and spec.get("type") == "apiKey":
            names.add(str(name).lower())
            if spec.get("name"):
                names.add(str(spec["name"]).lower())
    return names


def from_openapi(document, kind, where, base_url):
    endpoints = []
    credentials = api_key_names(document)
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise SpecError("the definition has no paths object")
    for path, raw_item in paths.items():
        path_item = resolve(raw_item, document)
        if not isinstance(path_item, dict):
            continue
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            endpoints.append({
                "value": str(path),
                "method": method.upper(),
                "kind": "api_endpoint",
                "source_url": "%s#/paths/%s/%s" % (where, path.replace("/", "~1"), method),
                # An apiKey header is the credential the auth row covers; feeding it
                # to the injection checks would plan an XSS test against an API key.
                "parameters": [item for item in parameters_of(operation, path_item, document)
                               if str(item.get("name") or "").lower() not in credentials],
                "sources": [where],
                "operation_id": str(operation.get("operationId") or ""),
                "summary": str(operation.get("summary") or ""),
                "security": security_of(operation, document),
                "content_types": content_types_of(operation, document),
                "declared_in": kind,
            })
    return endpoints


# --------------------------------------------------------------------------
# Postman
# --------------------------------------------------------------------------
def postman_url(url, variables):
    if isinstance(url, str):
        return url
    if not isinstance(url, dict):
        return ""
    raw = str(url.get("raw") or "")
    if raw:
        return raw
    host = url.get("host")
    path = url.get("path")
    host = ".".join(host) if isinstance(host, list) else str(host or "")
    path = "/".join(str(part) for part in path) if isinstance(path, list) else str(path or "")
    query = url.get("query") or []
    pairs = []
    for item in query:
        if isinstance(item, dict) and item.get("key") and not item.get("disabled"):
            pairs.append("%s=%s" % (item["key"], item.get("value") or ""))
    built = "%s/%s" % (host, path) if host or path else ""
    if pairs:
        built += "?" + "&".join(pairs)
    for name, value in variables.items():
        built = built.replace("{{%s}}" % name, str(value))
    return built


def from_postman(document, where, base_url):
    variables = {}
    for item in document.get("variable") or []:
        if isinstance(item, dict) and item.get("key"):
            variables[str(item["key"])] = item.get("value")
    endpoints = []

    def walk(items, trail):
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                walk(item["item"], trail + [str(item.get("name") or "")])
                continue
            request = item.get("request")
            if not isinstance(request, dict):
                continue
            url = postman_url(request.get("url"), variables)
            if not url:
                continue
            method = str(request.get("method") or "GET").upper()
            parameters, seen = [], set()

            def add(name, where_in, source):
                name = str(name or "").strip()
                if not name or (name, where_in) in seen:
                    return
                seen.add((name, where_in))
                parameters.append({"name": name, "in": where_in,
                                   "confidence": "observed", "source": source})

            raw_url = request.get("url")
            if isinstance(raw_url, dict):
                for item in raw_url.get("query") or []:
                    if isinstance(item, dict) and not item.get("disabled"):
                        add(item.get("key"), "query", "the query in the collection")
                for item in raw_url.get("variable") or []:
                    if isinstance(item, dict):
                        add(item.get("key"), "path", "the path variable in the collection")
            body = request.get("body") or {}
            if isinstance(body, dict):
                for item in body.get("urlencoded") or []:
                    if isinstance(item, dict) and not item.get("disabled"):
                        add(item.get("key"), "body", "the urlencoded body in the collection")
                for item in body.get("formdata") or []:
                    if isinstance(item, dict) and not item.get("disabled"):
                        add(item.get("key"), "body", "the form body in the collection")
                if body.get("mode") == "raw" and body.get("raw"):
                    try:
                        parsed = json.loads(body["raw"])
                    except ValueError:
                        parsed = None
                    if isinstance(parsed, dict):
                        for name in parsed:
                            add(name, "body", "the JSON body in the collection")
            auth = request.get("auth") or document.get("auth") or {}
            security = []
            if isinstance(auth, dict) and auth.get("type"):
                security.append({"name": str(auth["type"]), "type": str(auth["type"]),
                                 "scheme": str((auth.get(auth["type"]) or {}).get("key")
                                               if isinstance(auth.get(auth["type"]), dict)
                                               else auth["type"])})
            content_types = []
            headers = request.get("header") or []
            for header in headers:
                if isinstance(header, dict) and str(header.get("key") or "").lower() == "content-type":
                    content_types.append(str(header.get("value") or "").split(";")[0].strip())
            path = url.split("?", 1)[0]
            if base_url and path.startswith(base_url):
                path = path[len(base_url):] or "/"
            else:
                match = re.match(r"^https?://[^/]+(/.*)?$", path)
                if match:
                    path = match.group(1) or "/"
            endpoints.append({
                "value": path,
                "method": method,
                "kind": "api_endpoint",
                "source_url": "%s#/%s" % (where, "/".join([t for t in trail + [str(item.get('name') or '')] if t])),
                "parameters": parameters[:MAX_PARAMETERS],
                "sources": [where],
                "operation_id": str(item.get("name") or ""),
                "summary": str((item.get("request") or {}).get("description") or ""),
                "security": security,
                "content_types": sorted(set(content_types)),
                "declared_in": "postman",
            })

    walk(document.get("item"), [])
    return endpoints


# --------------------------------------------------------------------------
# From endpoints to rows
# --------------------------------------------------------------------------
def extra_rows(endpoint, plan_rows):
    """The three checks a definition asks for even with no parameters.

    `plan_rows` are the parameter rows the map already built for this endpoint;
    they are used only to know whether the parameter case is covered.
    """
    from engine.sources import whattotest as W

    rows = []
    security = endpoint.get("security") or []
    content_types = endpoint.get("content_types") or []

    def row(capability, check, why, parameter=None, where_in=None):
        rows.append({
            "endpoint": endpoint["value"],
            "kind": endpoint.get("kind"),
            "endpoint_state": "referenced",
            "existence": "unchecked",
            "route_status": None,
            "route_location": None,
            "route_lands_on": None,
            "method": endpoint.get("method") or "GET",
            "parameter": parameter,
            "parameter_in": where_in,
            "parameter_source": "the API definition",
            "parameter_confidence": "observed",
            "shape": "none",
            "capability": capability,
            "check": check,
            "why": why,
            "source_url": endpoint.get("source_url"),
            "unaffected_by_edge": capability in W.EDGE_PROOF,
        })

    row("methods",
        "which methods the endpoint answers, and whether an unsafe verb reaches it",
        "the definition declares %s for this path; what the server actually allows is the "
        "first thing to learn about it" % (endpoint.get("method") or "GET"))
    if security:
        named = ", ".join("%s (%s)" % (item["name"], item.get("scheme") or item["type"])
                          for item in security)
        row("jwt",
            "whether the token this endpoint accepts is weak or forgeable",
            "the definition requires %s here, so a token exists to test: the tool checks "
            "whether it can be forged or re-signed" % named)
    if content_types:
        row("rest_api",
            "which of the declared content types the endpoint accepts",
            "the definition declares %s as the request body type; the tool requests the "
            "path and reports what it answers" % ", ".join(content_types))
    return rows


def build_rows(endpoints, tools, host, apex, limit):
    """Rows in the map's shape: the map builds the parameter rows, this adds the rest."""
    from engine.sources import whattotest as W

    by_endpoint = {}
    parameter_rows = []
    if endpoints:
        # The map builds a row for an API path with no parameter too (the method it
        # answers), so it is always asked, not only when parameters exist.
        plan = W.test_plan({"endpoints": endpoints}, tools, host=host, apex=apex,
                           limit=max(limit * 4, 50))
        for entry in plan.get("entries") or []:
            parameter_rows.append(entry)
            by_endpoint.setdefault(entry.get("endpoint"), []).append(entry)
        untestable = plan.get("untestable") or []
        notes = plan.get("notes") or []
    else:
        untestable, notes = [], []

    rows = list(parameter_rows)
    for endpoint in endpoints:
        # Every operation gets the three checks a definition can ask for, not only
        # the ones that declare no parameter: a POST with a body still has a
        # method, an auth requirement and a content type.
        rows.extend(extra_rows(endpoint, by_endpoint.get(endpoint["value"]) or []))

    # Routing for the rows this tool added: the capability picks the tool.
    by_id = {str(tool.get("id")): tool for tool in tools or [] if tool.get("id")}
    for entry in rows:
        if entry.get("tool_id"):
            continue
        capability = entry.get("capability") or "rest_api"
        picked = None
        for tool_id, _adds in W.CAPABILITIES.get(capability, {}).get("ids", ()):
            tool_id = tool_id[0] if isinstance(tool_id, (tuple, list)) else tool_id
            tool = by_id.get(str(tool_id))
            if tool is not None and not tool.get("deprecated"):
                picked = tool
                break
        if picked is None:
            entry["tool_id"] = None
            entry["tool_name"] = None
        else:
            entry["tool_id"] = picked["id"]
            entry["tool_name"] = picked.get("name") or picked["id"]

    weight = {"parameter": 60, "auth": 50, "method": 40, "content_type": 30}
    for entry in rows:
        if entry.get("parameter"):
            kind = "parameter"
        elif entry.get("capability") == "jwt":
            kind = "auth"
        elif entry.get("capability") == "methods":
            kind = "method"
        else:
            kind = "content_type"
        entry["rank_score"] = weight[kind]
        entry.pop("capability", None)
    rows = [entry for entry in rows if entry.get("tool_id")]
    rows.sort(key=lambda item: (-item["rank_score"], item.get("endpoint") or "",
                                item.get("parameter") or ""))
    for index, entry in enumerate(rows[:max(1, limit)], start=1):
        entry["rank"] = index
    return rows[:max(1, limit)], len(rows), untestable, notes


def build(document, where, base_url, tools, limit):
    kind = format_of(document)
    if kind == "postman":
        endpoints = from_postman(document, where, base_url)
    else:
        endpoints = from_openapi(document, kind, where, base_url)
    if not endpoints:
        raise SpecError(
            "the definition parsed as %s but names no operation: %d path(s) with no method, "
            "or an empty collection" % (kind, len(document.get("paths") or {})))

    server = server_of(document, kind, base_url)
    host = ""
    if server:
        match = re.match(r"^[a-z]+://([^/]+)", server)
        host = match.group(1).split(":")[0] if match else ""
    apex = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host

    rows, total_rows, untestable, notes = build_rows(endpoints, tools, host, apex, limit)
    parameters = sum(len(item.get("parameters") or []) for item in endpoints)
    info = document.get("info") if isinstance(document.get("info"), dict) else {}
    results = {
        "format": kind,
        "title": str(info.get("title") or (document.get("info") or {}).get("name") or ""),
        "version": str(info.get("version") or ""),
        "server": server,
        "endpoints": len(endpoints),
        "parameters": parameters,
        "rows_total": total_rows,
        "rows": rows,
        "untestable": _contract.cap_list(untestable)[0],
        "endpoints_without_parameters": sum(1 for item in endpoints
                                            if not item.get("parameters")),
        "declared_auth": sorted({item["name"] for endpoint in endpoints
                                 for item in endpoint.get("security") or []}),
        "declared_content_types": sorted({name for endpoint in endpoints
                                          for name in endpoint.get("content_types") or []}),
        "notes": notes,
    }
    summary = ("%s (%s): %d endpoint(s), %d parameter(s) -> %d row(s) of coverage, "
               "%d of them kept; %d endpoint(s) declare no parameter and still get method, "
               "auth and content-type rows." % (
                   results["title"] or os.path.basename(where) if where != "-" else "stdin",
                   kind, len(endpoints), parameters, total_rows, len(rows),
                   results["endpoints_without_parameters"]))
    return results, summary


# --------------------------------------------------------------------------
# Self-test: two embedded definitions, parsed end to end, offline
# --------------------------------------------------------------------------
OPENAPI_FIXTURE = {
    "openapi": "3.0.3",
    "info": {"title": "Fixture API", "version": "1.0"},
    "servers": [{"url": "https://api.example.test/v1"}],
    # Declared once for the whole API: every operation inherits it, which is what
    # makes a parameterless operation still worth an auth row.
    "security": [{"bearer": []}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/pets": {
            "get": {"operationId": "listPets", "summary": "List pets",
                    "parameters": [{"name": "limit", "in": "query",
                                    "schema": {"type": "integer"}}]},
            "post": {"operationId": "createPet",
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object",
                         "required": ["name"],
                         "properties": {"name": {"type": "string"},
                                        "tag": {"type": "string"}}}}}}},
        },
        "/health": {"get": {"operationId": "health", "summary": "Liveness"}},
        "/pets/{petId}": {
            "parameters": [{"$ref": "#/components/parameters/PetId"}],
            "get": {"operationId": "getPet", "security": [{"bearer": []}]},
            "delete": {"operationId": "deletePet"},
        },
    },
    "components_note": "parameters are declared below, referenced above",
}
OPENAPI_FIXTURE["components"]["parameters"] = {
    "PetId": {"name": "petId", "in": "path", "required": True, "schema": {"type": "string"}}
}

POSTMAN_FIXTURE = {
    "info": {"name": "Fixture collection", "schema":
             "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "variable": [{"key": "baseUrl", "value": "https://api.example.test"}],
    "item": [
        {"name": "Pets", "item": [
            {"name": "List pets", "request": {
                "method": "GET",
                "url": {"raw": "{{baseUrl}}/pets?limit=10",
                        "query": [{"key": "limit", "value": "10"}]}}},
            {"name": "Create pet", "request": {
                "method": "POST",
                "header": [{"key": "Content-Type", "value": "application/json"}],
                "body": {"mode": "raw", "raw": "{\"name\": \"rex\", \"tag\": \"dog\"}"},
                "url": {"raw": "{{baseUrl}}/pets"}}},
        ]},
        {"name": "Health", "request": {"method": "GET", "url": {"raw": "{{baseUrl}}/health"}}},
    ],
}


def self_test():
    checks = {}
    with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        tools = json.load(handle)["tools"]
    try:
        results, summary = build(OPENAPI_FIXTURE, "fixture-openapi.json", "", tools, 25)
        checks["openapi parses"] = results["format"] == "openapi3"
        checks["openapi endpoints"] = results["endpoints"] == 5
        checks["$ref parameter resolved"] = any(
            row.get("parameter") == "petId" for row in results["rows"])
        checks["body schema becomes parameters"] = results["parameters"] >= 3
        health = [row for row in results["rows"] if row.get("endpoint") == "/health"]
        checks["no-parameter endpoint still gets rows"] = (
            len(health) >= 3 and all(row.get("tool_id") for row in health))
        checks["auth row follows the declared scheme"] = "bearer" in results["declared_auth"]
        checks["content type recorded"] = "application/json" in results["declared_content_types"]
    except Exception as failure:                     # noqa: BLE001 - the self-test reports
        checks["openapi parses"] = "raised %s: %s" % (type(failure).__name__, failure)
    try:
        results, _ = build(POSTMAN_FIXTURE, "fixture.postman.json", "", tools, 25)
        checks["postman parses"] = results["format"] == "postman"
        checks["postman nests folders"] = results["endpoints"] == 3
        checks["postman raw body keys reach the plan"] = (
            results["parameters"] >= 2
            or any(item.get("parameter") == "name" for item in results["untestable"]))
    except Exception as failure:                     # noqa: BLE001
        checks["postman parses"] = "raised %s: %s" % (type(failure).__name__, failure)
    try:
        format_of({"hello": "world"})
        checks["a document that is not a spec is refused"] = False
    except SpecError:
        checks["a document that is not a spec is refused"] = True
    ok = all(value is True for value in checks.values())
    print(json.dumps({"self_test": "ok" if ok else "failed", "checks": checks}, indent=2))
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("spec", nargs="?", help="OpenAPI/Swagger JSON, or a Postman collection")
    parser.add_argument("--base-url", help="override the server the definition names")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT,
                        help="rows to keep (default %d)" % DEFAULT_LIMIT)
    parser.add_argument("--self-test", action="store_true",
                        help="parse the two embedded fixtures and exit")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(0 if self_test() else 1)
    if not args.spec:
        _contract.emit(_contract.not_checked(
            tool="_api_spec", target=None,
            reason="no API definition was given (--self-test parses the embedded fixtures)",
            check="request"))

    try:
        document, where = load(args.spec)
        with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
            tools = json.load(handle)["tools"]
        results, summary = build(document, where, args.base_url, tools, args.limit)
    except SpecError as failure:
        _contract.emit(_contract.not_checked(
            tool="_api_spec", target=args.spec,
            reason=str(failure), check="parse"))
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as failure:
        _contract.emit(_contract.not_checked(
            tool="_api_spec", target=args.spec,
            reason="the definition stopped the reader: %s: %s" % (type(failure).__name__, failure),
            check="parse"))

    _contract.emit(_contract.report(
        tool="_api_spec",
        target=args.spec,
        status="completed",
        summary=summary,
        findings=[],
        results=results,
        extra={"version": "1.0.0"},
    ))


if __name__ == "__main__":
    main()

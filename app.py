# -*- coding: utf-8 -*-
"""curated-arsenal: browsing UI plus a guarded tool-execution API.

Every route that can start a tool goes through three gates before a process
exists: the shared secret (engine.security), the per-caller rate limit, and
the stored program scope for the named engagement (engine.engagements). Every
JSON response is the one envelope defined in engine.contract.

Configuration (environment):
    ARSENAL_API_KEY                 required; at least 24 characters
    ARSENAL_ENGAGEMENTS_DIR         where per-program scopes are stored
                                    (default data/engagements)
    ARSENAL_ENGAGEMENT_REFRESH_SECONDS  minimum seconds between automatic
                                    scope pulls for one program (default 3600)
    ARSENAL_RATE_LIMIT_PER_MINUTE   per-caller limit for tool routes (default 12)
    ARSENAL_TOOL_TIMEOUT            seconds per tool run (default 60, max 300)
    ARSENAL_WORK_DIR                sandbox directory for tool runs
    HACKERONE_API_USERNAME / HACKERONE_API_TOKEN / HACKERONE_API_TOKEN_FILE
                                    optional; enables scope pulls
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional

from flask import Flask, abort, current_app, render_template, request, send_from_directory

from engine import contract, hackerone, runner, scan_planner
from engine.engagements import (
    EngagementError,
    EngagementStore,
    build_engagement,
    min_refresh_seconds,
    normalise_program,
    seconds_since,
)
from engine.registry import Registry, RegistryError
from engine.scope import ScopeError, extract_host
from engine.security import (
    ApiCall,
    ApiDenied,
    current_call,
    open_route,
    public_config_summary,
    tool_route,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

REGISTRY = Registry(DATA_DIR)
ENGAGEMENTS = EngagementStore(base_dir=BASE_DIR)


def engagements() -> EngagementStore:
    """The scope store for this request, overridable in app.config for tests."""
    return current_app.config.get("ARSENAL_ENGAGEMENT_STORE") or ENGAGEMENTS


def registry() -> Registry:
    return current_app.config.get("ARSENAL_REGISTRY") or REGISTRY


app = Flask(__name__)
app.config.setdefault("JSON_SORT_KEYS", False)


# ---------------------------------------------------------------- helpers
def _bare_call() -> ApiCall:
    """An ApiCall for responses that never entered a decorated route."""
    return ApiCall(
        scan_id=contract.new_scan_id(),
        started_at=contract.utc_now(),
        caller_id="internal",
        authenticated=False,
    )


def _json_body() -> Dict[str, Any]:
    body = request.get_json(silent=True)
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise ApiDenied("invalid_request", "Request body must be a JSON object.", 400)
    return body


def _token_value(token: str) -> str:
    if token.startswith("-") and "=" in token:
        return token.split("=", 1)[1]
    return token


def _targets_in(argv: List[str]) -> List[str]:
    """Every argument that names a network target, in order."""
    targets: List[str] = []
    for token in argv:
        if token.startswith("-"):
            value = _token_value(token)
            if value == token:
                continue
        else:
            value = token
        if not value or value.startswith(("/", "./", "../", "~")):
            continue
        try:
            extract_host(value)
        except ScopeError:
            continue
        if value not in targets:
            targets.append(value)
    return targets


def _require_program(body: Dict[str, Any], targets: List[str]) -> str:
    program = str(body.get("program", "")).strip()
    if not program:
        if targets:
            raise ApiDenied(
                "invalid_request",
                "program is required: name the HackerOne program the target belongs to.",
                400,
                {"reason": "program_required"},
            )
        raise ApiDenied(
            "invalid_request",
            "program is required.",
            400,
            {"reason": "program_required"},
        )
    try:
        return normalise_program(program)
    except EngagementError as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_program"})


def _parse_stdout(stdout: str) -> Optional[Any]:
    """The tool's JSON payload, if it printed one."""
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except ValueError:
            return None
    return None


def _tool_payload(tool: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
    """The machine-readable result of one tool run."""
    payload = {
        "tool_id": tool.get("id"),
        "tool_version": registry().version_of(tool),
        "status": result.get("status"),
        "exit_code": result.get("exit_code"),
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr", ""),
        "parsed": _parse_stdout(result.get("stdout", "")),
        "timed_out": result.get("timed_out", False),
        "missing_dependency": result.get("missing_dependency"),
        "duration_ms": result.get("duration_ms", 0),
    }
    if result.get("stdout_truncated"):
        payload["stdout_truncated"] = True
    if result.get("stderr_truncated"):
        payload["stderr_truncated"] = True
    if result.get("message"):
        payload["message"] = result["message"]
    return payload


def _run_one(tool: Dict[str, Any], argv: List[str]) -> Dict[str, Any]:
    try:
        script = registry().script_path(tool)
    except RegistryError as exc:
        return {
            "status": "error",
            "error_code": "tool_file_missing",
            "message": str(exc),
            "stdout": "",
            "stderr": "",
        }
    return runner.run_tool(script, argv)


def _group_canonical(group: str) -> Optional[Dict[str, Any]]:
    candidates = [
        tool for tool in registry().groups().get(group, []) if not tool.get("deprecated")
    ]
    if not candidates:
        return None
    candidates.sort(
        key=lambda tool: (-int(tool.get("confidence_score") or 0), tool.get("id") or "")
    )
    return candidates[0]


# ---------------------------------------------------------------- pages
@app.route("/")
def index():
    tools = registry().public_tools(include_deprecated=False)
    deprecated = [tool for tool in registry().tools if tool.get("deprecated")]
    return render_template("index.html", tools=tools, deprecated_count=len(deprecated))


@app.route("/tool/<tool_id>")
def tool_detail(tool_id: str):
    tool = registry().get(tool_id)
    if not tool:
        abort(404)
    code_content = ""
    try:
        code_path = registry().script_path(tool)
        if os.path.isfile(code_path):
            with open(code_path, "r", encoding="utf-8", errors="replace") as handle:
                code_content = handle.read()
    except (OSError, RegistryError):
        code_content = ""
    review_content = ""
    review_path = registry().review_path(tool)
    if review_path:
        with open(review_path, "r", encoding="utf-8", errors="replace") as handle:
            review_content = handle.read()
    if not review_content:
        review_content = "No review available."
    return render_template(
        "tool_detail.html",
        tool=tool,
        code=code_content,
        review=review_content,
        tool_version=registry().version_of(tool),
    )


@app.route("/download/<tool_id>")
def download_tool(tool_id: str):
    tool = registry().get(tool_id)
    if not tool:
        abort(404)
    try:
        path = registry().script_path(tool)
    except RegistryError:
        abort(404)
    return send_from_directory(os.path.dirname(path), os.path.basename(path), as_attachment=True)


# ---------------------------------------------------------------- engagements
@app.route("/api/engagements", methods=["GET"])
@tool_route(engagements)
def api_list_engagements():
    call = current_call()
    store = engagements()
    return call.respond(
        result={
            "engagements": [engagement.summary() for engagement in store.list()],
            "total": len(store.list()),
        }
    )


@app.route("/api/engagements", methods=["POST"])
@tool_route(engagements)
def api_create_engagement():
    call = current_call()
    body = _json_body()
    try:
        engagement = build_engagement(
            program=body.get("program"),
            assets=body.get("assets"),
            out_of_scope=body.get("out_of_scope"),
            program_name=body.get("program_name"),
            program_url=body.get("program_url"),
            rate_limit_per_minute=body.get("rate_limit_per_minute"),
            source="manual",
        )
    except (EngagementError, ScopeError) as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_scope"})
    try:
        path = engagements().save(engagement)
    except OSError:
        raise ApiDenied(
            "not_configured",
            "The scope store is not writable on this deployment.",
            503,
            {"reason": "store_not_writable"},
        )
    return call.respond(
        result={"engagement": engagement.summary(), "stored": True},
        http_status=201,
        extra={"stored_path": os.path.basename(path)},
    )


@app.route("/api/engagements/<program>", methods=["GET"])
@tool_route(engagements)
def api_get_engagement(program: str):
    call = current_call()
    try:
        handle = normalise_program(program)
    except EngagementError as exc:
        raise ApiDenied("invalid_request", str(exc), 400)
    engagement = engagements().get(handle)
    if engagement is None:
        raise ApiDenied(
            "scope_denied",
            "No stored scope for that program.",
            404,
            {"reason": "program_not_registered"},
        )
    return call.respond(result={"engagement": engagement.as_record()})


@app.route("/api/engagements/<program>", methods=["DELETE"])
@tool_route(engagements)
def api_delete_engagement(program: str):
    call = current_call()
    try:
        handle = normalise_program(program)
    except EngagementError as exc:
        raise ApiDenied("invalid_request", str(exc), 400)
    removed = engagements().delete(handle)
    if not removed:
        raise ApiDenied("scope_denied", "No stored scope for that program.", 404,
                        {"reason": "program_not_registered"})
    return call.respond(result={"program": handle, "deleted": True})


@app.route("/api/engagements/<program>/sync", methods=["POST"])
@tool_route(engagements)
def api_sync_engagement(program: str):
    """Pull the program's scope from the HackerOne API once and store it."""
    call = current_call()
    try:
        handle = normalise_program(program)
    except EngagementError as exc:
        raise ApiDenied("invalid_request", str(exc), 400)
    store = engagements()
    existing = store.get(handle)
    if existing is not None and existing.source == "hackerone_api":
        elapsed = seconds_since(existing.stored_at)
        minimum = min_refresh_seconds()
        if elapsed is not None and elapsed < minimum:
            retry_after = max(1, int(round(minimum - elapsed)))
            raise ApiDenied(
                "rate_limited",
                "This program's scope was pulled recently. Wait before pulling it again.",
                429,
                {"retry_after_seconds": retry_after, "min_refresh_seconds": minimum},
                {"Retry-After": str(retry_after)},
            )
    try:
        record = hackerone.fetch_scope(handle)
    except hackerone.HackerOneNotConfigured as exc:
        raise ApiDenied(
            "not_configured", str(exc), 503, {"reason": "hackerone_token_missing"}
        )
    except hackerone.HackerOneError as exc:
        raise ApiDenied("tool_failed", str(exc), 502, {"reason": "hackerone_api_error"})
    try:
        engagement = build_engagement(
            program=record["program"],
            assets=record["assets"],
            out_of_scope=record.get("out_of_scope"),
            program_name=record.get("program_name"),
            program_url=record.get("program_url"),
            source="hackerone_api",
        )
        store.save(engagement)
    except (EngagementError, ScopeError) as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_scope"})
    except OSError:
        raise ApiDenied(
            "not_configured",
            "The scope store is not writable on this deployment.",
            503,
            {"reason": "store_not_writable"},
        )
    return call.respond(result={"engagement": engagement.summary(), "stored": True})


# ---------------------------------------------------------------- tool API
@app.route("/api/run_tool/<tool_id>", methods=["POST"])
@tool_route(engagements)
def api_run_tool(tool_id: str):
    call = current_call()
    tool, aliased_from = registry().resolve(tool_id)
    if tool is None:
        raise ApiDenied("tool_not_found", "Tool not found.", 404, {"tool_id": tool_id})
    call.tool_id = tool.get("id")
    call.tool_version = registry().version_of(tool)

    body = _json_body()
    try:
        argv = runner.validate_argv(body.get("args", []))
    except runner.ArgError as exc:
        raise ApiDenied("invalid_request", str(exc), 400)

    targets = _targets_in(argv)
    if targets:
        program = _require_program(body, targets)
        for target in targets:
            call.authorize(program, target)

    result = _run_one(tool, argv)
    payload = _tool_payload(tool, result)
    if aliased_from:
        payload["aliased_from"] = aliased_from
        payload["deprecated"] = True
    if result.get("status") == "timeout":
        return call.respond(
            status=contract.STATUS_TIMEOUT,
            result=payload,
            error=contract.error(
                "tool_timeout",
                result.get("message") or "Tool timed out.",
                {"timeout_seconds": runner.timeout_seconds()},
            ),
            http_status=504,
        )
    if result.get("error_code") == "dependency_missing":
        return call.respond(
            status=contract.STATUS_ERROR,
            result=payload,
            error=contract.error(
                "dependency_missing",
                result.get("message") or "A Python package is missing on the server.",
                {"package": result.get("missing_dependency")},
            ),
            http_status=500,
        )
    if result.get("status") != "ok":
        return call.respond(
            status=contract.STATUS_ERROR,
            result=payload,
            error=contract.error(
                result.get("error_code") or "tool_failed",
                result.get("message") or "The tool exited with an error.",
                {"exit_code": result.get("exit_code")},
            ),
            http_status=502,
        )
    return call.respond(result=payload)


@app.route("/api/workflow/recon", methods=["POST"])
@tool_route(engagements)
def api_workflow_recon():
    call = current_call()
    body = _json_body()
    target = str(body.get("target", "")).strip()
    if not target:
        raise ApiDenied("invalid_request", "target is required.", 400)
    program = _require_program(body, [target])
    call.authorize(program, target)

    subenum = _group_canonical("subdomain_enumeration")
    if subenum is None:
        raise ApiDenied("tool_not_found", "No subdomain enumeration tool is registered.", 404)
    call.tool_id = subenum.get("id")
    call.tool_version = registry().version_of(subenum)

    first = _run_one(subenum, [scan_planner.host_of(target)])
    result: Dict[str, Any] = {"step1_subdomains": _tool_payload(subenum, first)}

    scanner = _group_canonical("web_scanning")
    parsed = _parse_stdout(first.get("stdout", "")) or {}
    discovered = parsed.get("subdomains") if isinstance(parsed, dict) else None
    if scanner and isinstance(discovered, list) and discovered:
        call.tool_id = scanner.get("id")
        call.tool_version = registry().version_of(scanner)
        scans = []
        skipped = []
        for subdomain in [str(item) for item in discovered][:3]:
            try:
                call.authorize(program, subdomain)
            except ApiDenied as denied:
                skipped.append({"target": subdomain, "reason": denied.detail.get("reason")})
                continue
            scans.append(_tool_payload(scanner, _run_one(scanner, [subdomain])))
        result["step2_scans"] = scans
        if skipped:
            result["step2_skipped_out_of_scope"] = skipped
    elif scanner:
        result["step2_scans"] = []
    return call.respond(result=result)


@app.route("/api/smart_scan", methods=["POST"])
@tool_route(engagements)
def api_smart_scan():
    call = current_call()
    body = _json_body()
    target = str(body.get("target", "")).strip()
    if not target:
        raise ApiDenied("invalid_request", "target is required.", 400)
    target_type = scan_planner.detect_target_type(target)
    if target_type == "unknown":
        raise ApiDenied("invalid_target", "target is not a domain, IP address or URL.", 400)
    program = _require_program(body, [target])
    call.authorize(program, target)

    plans = scan_planner.plan_for_target(target, registry().public_tools())
    if not plans:
        raise ApiDenied(
            "tool_not_found",
            "No compatible tool is registered for this target type.",
            404,
            {"detected_type": target_type},
        )
    results = []
    for plan in plans:
        tool = plan["tool"]
        call.tool_id = tool.get("id")
        call.tool_version = registry().version_of(tool)
        results.append(_tool_payload(tool, _run_one(tool, plan["argv"])))
    return call.respond(
        result={
            "target": target,
            "detected_type": target_type,
            "tools_run": len(results),
            "results": results,
        }
    )


@app.route("/api/simulate/<tool_id>", methods=["POST"])
@tool_route(engagements)
def api_simulate(tool_id: str):
    call = current_call()
    tool = registry().get(tool_id)
    if tool is None:
        raise ApiDenied("tool_not_found", "Tool not found.", 404, {"tool_id": tool_id})
    call.tool_id = tool.get("id")
    call.tool_version = registry().version_of(tool)
    try:
        script = registry().script_path(tool)
    except RegistryError as exc:
        raise ApiDenied("tool_file_missing", str(exc), 404)
    if not os.path.isfile(script):
        raise ApiDenied("tool_file_missing", "Tool script is missing on the server.", 404)
    if os.path.join(BASE_DIR, "engine") not in sys.path:
        sys.path.insert(0, os.path.join(BASE_DIR, "engine"))
    try:
        from tool_simulator import simulate_tool
    except ImportError as exc:
        raise ApiDenied("internal_error", "Simulator unavailable: %s" % exc, 500)
    results = simulate_tool(script, runs=1000)
    # Deliberately not persisted: the deployment filesystem is read-only and a
    # scan request must not rewrite the registry.
    return call.respond(result=results)


# ---------------------------------------------------------------- read-only API
@app.route("/api/chat/<tool_id>", methods=["POST"])
@open_route()
def api_chat(tool_id: str):
    call = current_call()
    tool = registry().get(tool_id)
    if tool is None:
        raise ApiDenied("tool_not_found", "Tool not found.", 404, {"tool_id": tool_id})
    call.tool_id = tool.get("id")
    call.tool_version = registry().version_of(tool)
    message = str(_json_body().get("message", "")).lower()
    if any(word in message for word in ("what", "use", "does")):
        reply = (
            "This tool runs a security check against an authorised target. "
            "Open the review tab for usage and examples."
        )
    elif any(word in message for word in ("fix", "error")):
        reply = (
            "If the tool fails, check the stderr field of the response. A "
            "dependency_missing error means a Python package is not installed."
        )
    else:
        reply = "I can explain how to use this tool or help read its error output."
    return call.respond(result={"reply": reply})


@app.route("/api/cve/map", methods=["POST"])
@open_route()
def api_cve_map():
    call = current_call()
    technologies = _json_body().get("technologies", [])
    if not technologies:
        raise ApiDenied("invalid_request", "technologies is required.", 400)
    if not isinstance(technologies, list):
        raise ApiDenied("invalid_request", "technologies must be a list.", 400)
    cve_path = os.path.join(DATA_DIR, "cve_mapping.json")
    try:
        with open(cve_path, "r", encoding="utf-8") as handle:
            cve_db = json.load(handle)
    except (OSError, ValueError):
        raise ApiDenied("internal_error", "CVE database unavailable.", 500)
    findings = []
    for tech in technologies:
        for entry in cve_db.get(str(tech), []):
            findings.append(
                {
                    "technology": tech,
                    "cve": entry.get("cve"),
                    "severity": contract.canonical_severity(entry.get("severity")),
                    "cvss": entry.get("cvss"),
                    "affected_versions": entry.get("affected"),
                    "description": entry.get("desc"),
                }
            )
    findings.sort(key=lambda item: -(item.get("cvss") or 0))
    return call.respond(
        result={
            "technologies": technologies,
            "total_cves": len(findings),
            "findings": findings,
            "note": "These CVEs apply only if the detected version is in the affected range.",
        }
    )


@app.route("/api/analyze_chains", methods=["POST"])
@open_route()
def api_analyze_chains():
    call = current_call()
    scan_result = _json_body().get("scan_result", {})
    if not scan_result:
        raise ApiDenied("invalid_request", "scan_result is required.", 400)
    if DATA_DIR not in sys.path:
        sys.path.insert(0, DATA_DIR)
    try:
        import attack_chains

        chains = attack_chains.analyze_attack_chains(scan_result)
    except Exception as exc:  # noqa: BLE001 - reported as a clean API error
        raise ApiDenied("internal_error", "Chain analysis failed: %s" % exc, 500)
    return call.respond(result={"chains": chains, "total": len(chains)})


@app.route("/api/health")
@open_route()
def api_health():
    call = current_call()
    return call.respond(
        result={
            "config": public_config_summary(engagements()),
            "registry": registry().stats(),
            "tool_timeout_seconds": runner.timeout_seconds(),
        }
    )


@app.route("/api/tools")
@open_route()
def api_tools():
    call = current_call()
    include_deprecated = request.args.get("include_deprecated", "false").lower() == "true"
    tools = registry().public_tools(include_deprecated=include_deprecated)
    listing = [
        {
            "tool_id": tool.get("id"),
            "name": tool.get("name"),
            "category": tool.get("category"),
            "function_group": tool.get("function_group"),
            "tool_version": registry().version_of(tool),
            "deprecated": bool(tool.get("deprecated")),
            "replaced_by": tool.get("replaced_by"),
            "merge_status": tool.get("merge_status"),
        }
        for tool in tools
    ]
    return call.respond(
        result={
            "tools": listing,
            "total": len(listing),
            "groups": sorted(registry().groups().keys()),
        }
    )


# ---------------------------------------------------------------- errors
def _api_error(http_status: int, code: str, message: str, detail=None):
    call = _bare_call()
    return call.respond(
        status=contract.status_for_http(http_status),
        error=contract.error(code, message, detail),
        http_status=http_status,
    )


def _wants_json() -> bool:
    return request.path.startswith("/api/")


@app.errorhandler(404)
def handle_404(_error):
    if _wants_json():
        return _api_error(404, "tool_not_found", "No such endpoint.")
    return render_template("index.html", tools=registry().public_tools(), deprecated_count=0), 404


@app.errorhandler(405)
def handle_405(_error):
    if _wants_json():
        return _api_error(405, "invalid_request", "Method not allowed.")
    return "Method not allowed", 405


@app.errorhandler(413)
def handle_413(_error):
    if _wants_json():
        return _api_error(413, "invalid_request", "Request body is too large.")
    return "Request too large", 413


@app.errorhandler(500)
def handle_500(_error):
    if _wants_json():
        return _api_error(500, "internal_error", "The server hit an unexpected error.")
    return "Internal server error", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")

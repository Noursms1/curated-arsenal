# -*- coding: utf-8 -*-
"""curated-arsenal: browsing UI plus a guarded tool-execution API.

Every route that can start a tool goes through three gates before a process
exists: the shared secret (engine.security), the per-caller rate limit, and
the stored program scope for the named engagement (engine.engagements). Every
JSON response is the one envelope defined in engine.contract.

Configuration (environment):
    config/api_keys.json            per-caller key hashes (scripts/add_key.py)
    config/plans.json               the plans a caller may be on
    data/engagements/*.json         one committed scope file per program
    ARSENAL_RATE_LIMIT_PER_MINUTE   per-caller limit for tool routes (default 12)
    ARSENAL_TOOL_TIMEOUT            seconds per tool run (default 60, max 300)
    ARSENAL_WORK_DIR                sandbox directory for tool runs
    ARSENAL_ADMIN_SECRET            the only credential the admin view accepts
    ARSENAL_STATE_URL/_TOKEN        Redis REST store for callers and requests
    ARSENAL_STATE_PATH              JSON state file when no store is configured
    ARSENAL_PACKAGE_MAX_BYTES       largest package the run route accepts (default 128 MiB)
    ARSENAL_PACKAGE_BODY_BYTES      largest request body the host delivers; the cap is
                                    kept under it (default 4,400,000 on Vercel, else the
                                    cap plus 64 KiB)
    ARSENAL_UPLOAD_DEADLINE_SECONDS how long one upload may take (default 300)
"""
from __future__ import annotations

import datetime
import functools
import hashlib
import secrets
import io
import json
import os
import sys
import time
import uuid
from typing import Any, Dict, List, Optional

from flask import (Flask, abort, current_app, g, has_app_context, redirect,
                    render_template, request, send_file,
                   send_from_directory)
from engine.refusal import APP_GUARD, PROGRAM_SCOPE
from engine import environment, preview_data  # noqa: F401
from engine import (artefacts, audit, binding, contract, tally as tally_module, failures,
                    findings as findings_model, history, identity, pilot as pilot_module,
                    sample_pack as sample_module,
                    pipeline, policy_read, program_profiles, program_rules, recon,
                    hunt_population,
                    refusals as refusals_module, step_log, step_policy,
                    runner, scan_planner, sessions, validation, container,
                    verdict as verdict_model,
                    tool_lines as tool_lines_model,
                    billing as billing_model, first_result as first_result_model,
                    limits as limits_model, quota as quota_model,
                    idempotency as idempotency_model,
                    ops as ops_model,
                    usage as usage_model)
from engine import access as access_module
from engine.access import AccessControl, AccessError
from engine import access_notifications
from engine import invitations
from engine import policy_read
from engine.engagements import EngagementError, EngagementStore, normalise_program
from engine.keys import KeyStore
from engine.plans import PlanCatalogue
from engine.registry import Registry, RegistryError
from engine.scope import ScopeDenied, ScopeError, extract_host
from engine.security import (
    ADMIN_HEADER,
    ADMIN_SECRET_ENV,
    ApiCall,
    ApiDenied,
    admin_configured,
    admin_route,
    client_ip,
    LIMITER,
    ADMIN_ACTOR,
    current_call,
    form_route,
    open_route,
    public_config_summary,
    tool_route,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

REGISTRY = Registry(DATA_DIR)
ENGAGEMENTS = EngagementStore(base_dir=BASE_DIR)
KEYS = KeyStore(base_dir=BASE_DIR)
PLANS = PlanCatalogue(base_dir=BASE_DIR)
ACCESS = AccessControl(
    plans=PLANS,
    base_dir=BASE_DIR,
    key_store_factory=lambda: keys(),
)
NO_STORE = {"Cache-Control": "no-store"}


def _migrate_limits_once() -> None:
    """Convert any key that carried a null ceiling, once per process, best effort.

    A deployment whose store cannot be read at boot must still boot: the migration
    then happens on the first admin call that touches the state, or from
    `POST /api/admin/limits/migrate`. Nothing here is allowed to raise into an
    import, because a failed migration must not stop the app from answering.
    """
    try:
        ACCESS.migrate_null_limits()
    except Exception:  # noqa: BLE001 - see the docstring
        pass


_migrate_limits_once()

# A run whose input is a file rather than a host carries that file in the request
# body. The field the arguments name it with is a placeholder: the caller writes
# `@package` where the tool's file argument goes, and the route replaces it with
# the path of the copy it wrote into the run's own sandbox. The path is never
# taken from the caller, because a caller that could name a path could name one
# outside the sandbox.
PACKAGE_FIELD = "@package"
PACKAGE_MAX_ENV = "ARSENAL_PACKAGE_MAX_BYTES"
PACKAGE_BODY_ENV = "ARSENAL_PACKAGE_BODY_BYTES"
UPLOAD_DEADLINE_ENV = "ARSENAL_UPLOAD_DEADLINE_SECONDS"
PACKAGE_CHUNK_BYTES = 1024 * 1024

# What a real package needs. PayPal's and Coinbase's Android builds run 60-100 MB,
# and the two tools that read a package refuse only above 512 MB, so the site's
# cap was the binding limit: a package from either program could not be given to
# it at all. It is a per-deployment value now, and this is the default a
# deployment that can take the body starts from.
PACKAGE_MAX_DEFAULT_BYTES = 128 * 1024 * 1024

# Vercel Functions accept request bodies up to 4.5 MB by default, with 20 MiB in
# public beta on the Node, Python and Bun runtimes (Vercel docs, functions
# limitations, read 2026-12-22). On that host the ceiling stays under the host's
# own, so a package over the cap is refused by this route with a code and a
# record rather than by the platform with an empty 413.
SERVERLESS_BODY_CEILING_BYTES = 4_400_000

# The ceiling sits a little above the cap, so a body just over the cap is refused
# by the check that names the cap rather than by a ceiling that names nothing.
BODY_SLACK_BYTES = 64 * 1024

# How long one upload may take. A 100 MB package over a 5 Mbit/s uplink is about
# 170 s, so this leaves room for a slow connection and still ends before the
# shortest request timeout the deployment is expected to run under.
UPLOAD_DEADLINE_DEFAULT_SECONDS = 300


def _positive_int(name: str, default: int) -> int:
    """An integer from the environment, or the default when it is not one."""
    raw = os.environ.get(name, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def package_limits() -> Dict[str, int]:
    """This deployment's package cap, and the body ceiling it sits under.

    Two numbers, because they answer two questions. `cap_bytes` is what the route
    refuses over, and it is the number the refusal names. `body_ceiling_bytes` is
    the largest request body the host will deliver at all; the cap is kept under
    it, because a limit the platform enforces is a 413 with no record, and a
    limit this route enforces is a record that says what was refused.

    A deployment states both: `ARSENAL_PACKAGE_MAX_BYTES` sets the cap, and
    `ARSENAL_PACKAGE_BODY_BYTES` states the ceiling where the host has no safe
    default here. On Vercel the ceiling defaults to 4,400,000 bytes, under the
    platform's 4.5 MB limit, because a bigger cap there would be a promise the
    deployment cannot keep. A cap configured above the ceiling is clamped down to
    it, and the refusal carries both numbers so the clamp is visible rather than
    silent.
    """
    configured = _positive_int(PACKAGE_MAX_ENV, PACKAGE_MAX_DEFAULT_BYTES)
    ceiling = _positive_int(PACKAGE_BODY_ENV, 0)
    if not ceiling:
        ceiling = (SERVERLESS_BODY_CEILING_BYTES if os.environ.get("VERCEL")
                   else configured + BODY_SLACK_BYTES)
    ceiling = max(ceiling, BODY_SLACK_BYTES * 2)
    return {
        "configured_cap_bytes": configured,
        "body_ceiling_bytes": ceiling,
        "cap_bytes": min(configured, ceiling - BODY_SLACK_BYTES),
    }


def package_max_bytes() -> int:
    """The largest package this deployment accepts, and the cap it refuses over."""
    return package_limits()["cap_bytes"]


def upload_deadline_seconds() -> int:
    """How long one upload may take before it is refused as unfinished."""
    return _positive_int(UPLOAD_DEADLINE_ENV, UPLOAD_DEADLINE_DEFAULT_SECONDS)


def engagements() -> EngagementStore:
    """The scope store for this request, overridable in app.config for tests."""
    return current_app.config.get("ARSENAL_ENGAGEMENT_STORE") or ENGAGEMENTS


def keys() -> KeyStore:
    """The key store for this request, overridable in app.config for tests."""
    return current_app.config.get("ARSENAL_KEY_STORE") or KEYS


def access() -> AccessControl:
    """The access layer for this request, overridable in app.config for tests."""
    return current_app.config.get("ARSENAL_ACCESS") or ACCESS


def registry() -> Registry:
    return current_app.config.get("ARSENAL_REGISTRY") or REGISTRY


app = Flask(__name__)
app.config.setdefault("JSON_SORT_KEYS", False)
# The platform's own body ceiling stays a little above the cap intake enforces,
# so an upload just over the cap is refused by our check, with a record and a
# code, instead of by the host with an empty 413.
app.config.setdefault("MAX_CONTENT_LENGTH", package_limits()["body_ceiling_bytes"])


@functools.lru_cache(maxsize=1)
def static_version() -> str:
    """A token that changes when the static files do, for cache busting.

    The bundle URL has no hash in it, so a browser that never revalidates keeps
    an old script until it is refreshed by hand. Keyed to the commit the deploy
    was built from when the host provides one, otherwise to the newest mtime
    under static/. Read once per process: a new deploy is a new process.
    """
    commit = (os.environ.get("VERCEL_GIT_COMMIT_SHA") or "").strip()
    if commit:
        return commit[:12]
    newest = 0.0
    for root, _dirs, names in os.walk(app.static_folder or "static"):
        for name in names:
            try:
                newest = max(newest, os.path.getmtime(os.path.join(root, name)))
            except OSError:
                continue
    return str(int(newest))


@app.context_processor
def _static_version() -> Dict[str, str]:
    return {"static_version": static_version()}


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


# The form fields that carry a boolean rather than text. A form has no types, so
# each of these is read the way the JSON body's own truthiness is read.
_FORM_FLAGS = ("allow_attested", "allow_unverified")


def _request_body() -> Dict[str, Any]:
    """The body of a run request, JSON or multipart.

    A run whose input is a file cannot be JSON, so the same route takes a form:
    its fields are the JSON body's own keys, and `args` travels as a JSON array in
    one of them. One route, because the gate in front of a run is the same gate
    whether the input is a host or a package, and a second route is how the two
    drift apart.
    """
    if not (request.files or request.form):
        return _json_body()
    body: Dict[str, Any] = {}
    for key, value in request.form.items():
        if key == "args":
            try:
                parsed = json.loads(value)
            except ValueError:
                raise ApiDenied(
                    "invalid_request",
                    "args must be a JSON array of strings, not %r." % (value[:60],),
                    400,
                    {"reason": "args_not_json"},
                )
            if not isinstance(parsed, list):
                raise ApiDenied(
                    "invalid_request", "args must be a JSON array of strings.", 400,
                    {"reason": "args_not_json"},
                )
            body["args"] = [str(item) for item in parsed]
        elif key in _FORM_FLAGS:
            body[key] = str(value).strip().lower() in ("1", "true", "yes", "on")
        else:
            body[key] = value
    return body


def _discard(path: str) -> None:
    """Remove a partial upload. A refusal leaves nothing behind."""
    try:
        os.unlink(path)
    except OSError:
        pass


def _arm_read_timeout(seconds: int) -> bool:
    """Give a stalled read a deadline, where the server exposes its connection.

    The deadline checked between chunks bounds an upload that keeps sending. This
    bounds one that stops sending in the middle of a chunk, which would otherwise
    hold a worker open until the server's own timeout. Werkzeug's development
    server hands its socket to the application; a WSGI server that does not (the
    gunicorn worker here does not) leaves the between-chunk deadline as the bound
    inside the request, and its own worker timeout as the outer one. Declared,
    because an upload deadline that only works on one server is a number, not a
    guarantee.
    """
    sock = request.environ.get("werkzeug.socket")
    if sock is None:
        return False
    try:
        sock.settimeout(seconds)
        return True
    except (AttributeError, OSError):
        return False


def _too_large(limits: Dict[str, int], size: int) -> ApiDenied:
    """The refusal for a package over this deployment's cap.

    It carries the cap, the ceiling the cap is kept under, the variable that
    raises the cap, and the command line that reads the same package with the same
    evidence. A hunter with a 90 MB build and a refusal reading "413" has nothing
    to do next; one with this refusal has a number to raise and a route to run.
    """
    cap = limits["cap_bytes"]
    message = ("The package is larger than the %d bytes (%.1f MiB) this deployment "
               "accepts." % (cap, cap / (1024.0 * 1024.0)))
    if limits["configured_cap_bytes"] > cap:
        message += (" The cap is configured at %d bytes, and the host delivers at most %d "
                    "bytes in one request body, so the smaller number is the cap."
                    % (limits["configured_cap_bytes"], limits["body_ceiling_bytes"]))
    message += (" %s raises the cap on a deployment that can take the body. The same "
                "package is read with the same tool and the same evidence on the "
                "command line: python data/scripts/apk_surface.py --apk <file> --json."
                % PACKAGE_MAX_ENV)
    return ApiDenied(
        "package_too_large",
        message,
        413,
        {"reason": "package_too_large",
         "cap_bytes": cap,
         "cap_mib": round(cap / (1024.0 * 1024.0), 2),
         "configured_cap_bytes": limits["configured_cap_bytes"],
         "body_ceiling_bytes": limits["body_ceiling_bytes"],
         "cap_env": PACKAGE_MAX_ENV},
    )


def _deadline_refusal(deadline: int, size: int) -> ApiDenied:
    """The refusal for an upload that did not finish inside its deadline."""
    return ApiDenied(
        "upload_deadline_exceeded",
        "The upload did not finish within the %d seconds this deployment allows for one "
        "request body, so it was refused with %d bytes received. A package too large for "
        "this connection is read with the same tool and the same evidence on the "
        "command line: python data/scripts/apk_surface.py --apk <file> --json."
        % (deadline, size),
        408,
        {"reason": "upload_deadline_exceeded", "deadline_seconds": deadline,
         "bytes_received": size},
    )


class _DeadlineReader:
    """The request body, readable only inside the deployment's deadline.

    Werkzeug parses a multipart body in full before a view sees `request.files`,
    so a deadline checked in the view is checked after the slow part is already
    over: a client dripping 100 kB/s holds a worker for the whole transfer and the
    check never fires. This wraps the input stream instead, so the deadline
    applies to the reads that wait for the network, wherever in the stack they
    happen. It counts what it has handed over, so the refusal can say how far the
    upload got.
    """

    def __init__(self, stream: Any, seconds: int):
        self._stream = stream
        self._seconds = seconds
        self._started = time.monotonic()
        self._served = 0

    def _check(self) -> None:
        if time.monotonic() - self._started > self._seconds:
            raise _deadline_refusal(self._seconds, self._served)

    def read(self, size: int = -1) -> bytes:
        self._check()
        chunk = self._stream.read(size)
        self._served += len(chunk or b"")
        self._check()
        return chunk

    def readline(self, size: int = -1) -> bytes:
        self._check()
        line = self._stream.readline(size)
        self._served += len(line or b"")
        self._check()
        return line

    def readinto(self, buffer: Any) -> int:
        self._check()
        count = self._stream.readinto(buffer)
        self._served += int(count or 0)
        self._check()
        return count

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


@app.before_request
def _bound_the_request_body() -> None:
    """Give a request body the deployment's deadline before anything reads it.

    Registered as a hook rather than checked in the routes that take a package,
    because the reads that wait for the network happen inside the framework's
    form parsing, before any view body runs. A route that takes no body is not
    affected: nothing reads the stream, so the wrapper never raises.
    """
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    stream = request.environ.get("wsgi.input")
    if stream is None:
        return None
    seconds = upload_deadline_seconds()
    request.environ["wsgi.input"] = _DeadlineReader(stream, seconds)
    _arm_read_timeout(seconds)
    return None


@app.errorhandler(ApiDenied)
def _handle_api_denied(denied: ApiDenied):
    """A refusal raised outside a decorated route still answers in the envelope.

    The deadline is raised from inside the body read, which can happen before or
    outside the route decorators that format a refusal. Without this it would
    reach the caller as a 500, which would say the server broke rather than that
    the upload did not finish.
    """
    return _bare_call().deny(denied)


def _receive_package() -> Dict[str, Any]:
    """Take an uploaded package into the run's sandbox, and hash it on the way in.

    The bytes are written as they arrive, a chunk at a time, so the package is
    never held whole in the web process and an oversize upload is refused while it
    is being read rather than after. The type comes from the first bytes, never
    from the name. Nothing here opens the package: the tool that reads it is the
    only thing that parses it, and it parses it in its own process.
    """
    upload = request.files.get("file")
    if upload is None:
        raise ApiDenied(
            "file_required",
            "Send the package as the multipart field 'file', with 'args' naming %r where "
            "the tool's file argument goes." % PACKAGE_FIELD,
            400,
            {"reason": "file_required"},
        )
    limits = package_limits()
    limit = limits["cap_bytes"]
    deadline = upload_deadline_seconds()
    directory = os.path.join(runner.work_dir(), "packages")
    os.makedirs(directory, exist_ok=True)
    partial = os.path.join(directory, ".incoming-%s" % uuid.uuid4().hex)
    digest = hashlib.sha256()
    size = 0
    head = b""
    started = time.monotonic()
    _arm_read_timeout(deadline)
    try:
        with open(partial, "wb") as handle:
            while True:
                try:
                    chunk = upload.stream.read(PACKAGE_CHUNK_BYTES)
                except TimeoutError:
                    raise _deadline_refusal(deadline, size)
                if not chunk:
                    break
                if not head:
                    head = chunk[:artefacts.SNIFF_BYTES]
                size += len(chunk)
                if size > limit:
                    raise _too_large(limits, size)
                if time.monotonic() - started > deadline:
                    raise _deadline_refusal(deadline, size)
                digest.update(chunk)
                handle.write(chunk)
    except ApiDenied:
        _discard(partial)
        raise
    except OSError as exc:
        _discard(partial)
        raise ApiDenied(
            "package_unreadable", "The upload could not be written: %s" % exc, 500,
            {"reason": "package_unreadable"},
        )
    if not size:
        _discard(partial)
        raise ApiDenied("empty_package", "The upload carried no bytes.", 400,
                        {"reason": "empty_package"})
    detected = artefacts.detect_type(head)
    if detected != "apk_or_zip":
        _discard(partial)
        raise ApiDenied(
            "unsupported_type",
            "The first bytes of this upload are not a zip container, so it is not an "
            "Android package. The type is read from the bytes, not from the name.",
            415,
            {"reason": "unsupported_type", "detected_type": detected},
        )
    digest_hex = digest.hexdigest()
    name = "%s.apk" % digest_hex[:32]
    os.replace(partial, os.path.join(directory, name))
    return {
        "sha256": digest_hex,
        "size": size,
        "filename": upload.filename,
        "stored_as": "packages/%s" % name,
    }


def _with_package(argv: List[str], package: Dict[str, Any]) -> List[str]:
    """The arguments with the package placeholder replaced by the copy's path.

    The path is relative to the sandbox and starts with `./`, so the runner's own
    check keeps it inside the directory the tool runs in, and the target reader
    does not mistake a file for a host.
    """
    if PACKAGE_FIELD not in argv:
        raise ApiDenied(
            "package_argument_required",
            "A package was uploaded and no argument asks for it: pass %r where the "
            "tool's file argument goes." % PACKAGE_FIELD,
            400,
            {"reason": "package_argument_required"},
        )
    return [("./" + package["stored_as"]) if token == PACKAGE_FIELD else token
            for token in argv]


def _token_value(token: str) -> str:
    if token.startswith("-") and "=" in token:
        return token.split("=", 1)[1]
    return token


def _targets_in(argv: List[str]) -> List[str]:
    """Every argument that names a network target, in order.

    A comma-separated list of hosts is split, because a tool given
    `a.test,b.test` scans both and checking only the joined string would let the
    second one through.
    """
    targets: List[str] = []
    for token in argv:
        value = _token_value(token) if token.startswith("-") else token
        if not value or value.startswith(("/", "./", "../", "~")):
            continue
        candidates = [value]
        if "," in value:
            candidates.extend(part.strip() for part in value.split(",") if part.strip())
        for candidate in candidates:
            try:
                extract_host(candidate)
            except ScopeError:
                continue
            if candidate not in targets:
                targets.append(candidate)
    return targets


def _guard_scope(targets: List[str]) -> List[str]:
    """The hosts a run may reach, read from the arguments as hosts.

    The scope guard compares the host a socket went to with an entry in this
    list, so every entry has to be a host. The route used to pass the arguments
    themselves, and an argument written as a URL never equalled the host it
    names: `https://api.tumblr.com` is not `api.tumblr.com`, so a target the
    program's own scope lists was refused as out of scope after the scope check
    had just accepted it. The reading here is the one the scope check already
    made (engine.scope.extract_host), so the guard and the check that admitted
    the run agree about which host this is.
    """
    hosts: List[str] = []
    for target in targets or []:
        try:
            host = extract_host(target)
        except ScopeError:
            continue
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _refused_before_sending(result: Dict[str, Any]) -> bool:
    """Whether the scope guard refused every connection this run judged.

    Read from the guard's log, which is the process that made the decisions, and
    not from the tool's own account of itself. A run that wrote no log, judged
    nothing, or got even one connection out is not this case and is charged like
    any other.
    """
    entries = result.get("guard")
    if not isinstance(entries, list) or not entries:
        return False
    return all(isinstance(entry, dict) and entry.get("verdict") == "refused"
               for entry in entries)


def _refund_scan(call) -> None:
    """Give back the scan this call spent, because nothing was sent.

    A counter that cannot be corrected is not a reason to fail a run whose result
    is already in hand, so a refusal here is swallowed and the charge stands.
    """
    if not getattr(call, "quota_status", None):
        return
    try:
        refunded = quota_model.QUOTA.refund(call.account_id, call.numbers["daily_quota"])
    except Exception:  # noqa: BLE001 - a refund must never turn a run into an error
        return
    if refunded:
        call.quota_status = refunded


def _refuse_unverifiable_arguments(argv: List[str], targets: List[str]) -> None:
    """A selected program leaves no room for an argument we cannot check.

    With no recognisable target there is nothing to check the run against, and a
    URL-shaped argument that did not parse as a target could still be the thing
    the tool reaches. Both are refused rather than run unchecked.
    """
    if not targets:
        raise ApiDenied(
            "invalid_target",
            "A program is selected, so the request has to name a target that can be "
            "checked against that program's scope. None of the arguments is one.",
            400,
            {"reason": "unverified_target"},
        )
    for token in argv:
        value = _token_value(token) if token.startswith("-") else token
        if "://" not in value:
            continue
        if value in targets:
            continue
        raise ApiDenied(
            "invalid_target",
            "A program is selected and one argument looks like a URL that could not be "
            "checked against its scope, so the run was refused.",
            400,
            {"reason": "unverified_target"},
        )


def _hackerone_handle(body: Dict[str, Any]) -> Optional[str]:
    """The researcher handle to send, from the request or the deployment config.

    Two independent sources name the same person: the HackerOne API username this
    request authenticates with (``X-HackerOne-Username``, or the deployment's
    ``HACKERONE_API_USERNAME``), and this handle, which becomes the outbound
    ``HackerOne:`` header. They can drift - a browser tab still holding an old
    username while the deployment's handle has moved on - and a stale handle emits
    a header that names the wrong researcher on traffic that is otherwise
    authorised. So a run where both are known and they disagree is refused here,
    before any tool starts, rather than sent under an identity the caller did not
    choose. One source, or none, has nothing to disagree with, and the state is
    reported with the refusal so the drift is visible.
    """
    from engine import hackerone_api, hackerone_header

    raw = body.get("hackerone_handle")
    if raw is None or not str(raw).strip():
        raw = os.environ.get(hackerone_header.HANDLE_ENV)
    try:
        handle = hackerone_header.normalize_handle(raw)
    except ValueError as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_handle"})
    username = (request.headers.get(hackerone_api.USERNAME_HEADER) or "").strip()
    if not username:
        username = (os.environ.get(hackerone_api.USERNAME_ENV) or "").strip()
    identity = hackerone_header.identity_state(username, handle)
    if identity["state"] == hackerone_header.DISAGREES:
        raise ApiDenied(
            "invalid_request",
            identity["detail"],
            400,
            {"reason": "hackerone_identity_disagrees",
             "username": identity["username"],
             "handle": identity["handle"]},
        )
    return handle


def _hackerone_credentials():
    """The credentials for this request as (username, token), or None.

    The headers win: a caller who sends X-HackerOne-Username and
    X-HackerOne-Token is never overridden by the deployment's own pair. When the
    request carries neither, the deployment's pair is used, from
    HACKERONE_API_USERNAME and HACKERONE_API_TOKEN, so a scan can run in verified
    mode without every caller holding a token. Either way the values are used for
    this request only and are never stored, logged, put in the run record or
    returned.
    """
    from engine import hackerone_api

    username = (request.headers.get(hackerone_api.USERNAME_HEADER) or "").strip()
    token = (request.headers.get(hackerone_api.TOKEN_HEADER) or "").strip()
    if not username and not token:
        username = (os.environ.get(hackerone_api.USERNAME_ENV) or "").strip()
        token = (os.environ.get(hackerone_api.TOKEN_ENV) or "").strip()
        if not username and not token:
            return None
        if not username or not token:
            # A half-set deployment pair is a misconfiguration, not a caller
            # error, and it must not silently fall back to attested mode.
            raise ApiDenied(
                "not_configured",
                "This deployment sets one of %s and %s but not both."
                % (hackerone_api.USERNAME_ENV, hackerone_api.TOKEN_ENV),
                503,
                {"reason": "hackerone_env_incomplete"},
            )
    if not username or not token:
        raise ApiDenied(
            "invalid_request",
            "Send both %s and %s, or neither."
            % (hackerone_api.USERNAME_HEADER, hackerone_api.TOKEN_HEADER),
            400,
            {"reason": "hackerone_credentials_incomplete"},
        )
    return (username, token)


def _hackerone_headers():
    from engine import hackerone_api

    return (hackerone_api.USERNAME_HEADER, hackerone_api.TOKEN_HEADER)


def _preflight_hackerone_credentials():
    """Is the credential alive, before a run spends anything on it?

    A rejected token and a clean target both come back with nothing, and the run
    would read as "no findings" when the truth is "we were not allowed to ask".
    One cheap authenticated request at the start separates them.
    """
    from engine import credential_check

    pair = _hackerone_credentials()
    if not pair:
        return None
    username, token = pair
    # A test sets a probe so no test reaches the network; the deployment uses the
    # real one. `False` skips the preflight outright.
    probe = app.config.get("HACKERONE_CREDENTIAL_PROBE")
    if probe is False:
        return None
    state = credential_check.check(username, token, probe=probe)
    if state.get("state") == credential_check.REJECTED:
        raise ApiDenied(
            "upstream_unavailable",
            state.get("detail") or "the HackerOne credential was rejected",
            502,
            {"reason": "hackerone_credentials_rejected",
             "token_page": state.get("token_page")},
        )
    return state


def _require_hackerone_credentials():
    credentials = _hackerone_credentials()
    if credentials is None:
        raise ApiDenied(
            "invalid_request",
            "This route needs HackerOne API credentials in %s and %s."
            % _hackerone_headers(),
            400,
            {"reason": "hackerone_credentials_required"},
        )
    return credentials


def _hackerone_failure(exc):
    """Map a HackerOne error onto the API's own error vocabulary."""
    from engine import hackerone_api

    if isinstance(exc, hackerone_api.HackerOneCredentialsRejected):
        return ApiDenied(
            "upstream_unavailable", str(exc), 502, {"reason": "hackerone_credentials_rejected"}
        )
    return ApiDenied("upstream_unavailable", str(exc), 502, {"reason": "hackerone_unavailable"})


def _intigriti_credentials():
    """The Intigriti PAT and researcher username for this request, or None.

    They come from the X-Intigriti-Token and X-Intigriti-Username headers, or
    from the deployment's environment when the panel has none. The PAT is used
    for this request only: it is never stored, logged, put in the run record or
    returned. The username is not a secret, but a program's required header is
    written with a <username> placeholder, so a run needs it to send the header
    the program asked for.
    """
    from engine import intigriti_api

    pat = (request.headers.get(intigriti_api.PAT_HEADER) or os.environ.get(intigriti_api.PAT_ENV) or "").strip()
    username = (
        request.headers.get(intigriti_api.USERNAME_HEADER)
        or os.environ.get(intigriti_api.USERNAME_ENV)
        or ""
    ).strip()
    if not pat:
        return None
    return (pat, username or None)


def _require_intigriti_credentials():
    credentials = _intigriti_credentials()
    if credentials is None:
        from engine import intigriti_api

        raise ApiDenied(
            "invalid_request",
            "This route needs an Intigriti personal access token in %s (or %s on the "
            "deployment)." % (intigriti_api.PAT_HEADER, intigriti_api.PAT_ENV),
            400,
            {"reason": "intigriti_credentials_required"},
        )
    return credentials


def _intigriti_failure(exc):
    """Map an Intigriti error onto the API's own error vocabulary."""
    from engine import intigriti_api

    if isinstance(exc, intigriti_api.IntigritiCredentialsRejected):
        return ApiDenied(
            "upstream_unavailable", str(exc), 502, {"reason": "intigriti_credentials_rejected"}
        )
    if isinstance(exc, intigriti_api.IntigritiForbidden):
        # Restricted access, not a verdict about the program: the platform answers a
        # 403 for a permission the token lacks, terms not re-accepted, an account that
        # is not identity-checked, and a rate limit. None of those means "no such
        # program", and the same status is what a wrong URL gets from the web page.
        return ApiDenied(
            "unauthorized", str(exc), 403,
            {"reason": "intigriti_forbidden",
             "restricted": True,
             "reasons": getattr(exc, "reasons", []),
             "causes": intigriti_api.FORBIDDEN_CAUSES,
             "not_a_verdict": "a 403 is an answer about access, not about whether the program exists"},
            party=APP_GUARD)
    return ApiDenied("upstream_unavailable", str(exc), 502, {"reason": "intigriti_unavailable"})


def _intigriti_lookup(reference: Optional[str] = None):
    """A scope lookup bound to the token in this request, or None.

    It has the same shape as the HackerOne lookup - one call, one scope object -
    so the authorisation path does not care which platform a program is on.
    Intigriti addresses a program by its guid, so a caller that selected one in
    the panel passes it here and it is used whatever name the program is called
    by elsewhere.
    """
    from engine import intigriti_api

    from engine import intigriti_profile

    credentials = _intigriti_credentials()
    if credentials is None:
        return None
    pat, username = credentials
    wanted = str(reference or "").strip()

    def lookup(program: str):
        record, scope = intigriti_api.fetch_program_bundle(wanted or program, pat)
        # The profile travels on the scope so the gate reads the program's own
        # structured rules, not a keyword match over its prose.
        scope.profile = intigriti_profile.build_profile(record, username=username)
        return scope

    return lookup


def _intigriti_attestation(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The code-of-conduct answers this request carries, if any.

    Two keys are read because two callers exist: the panel sends `ai_use`, and a
    script that has already run the gate sends its `attestation` record. Neither
    is invented here: an absent attestation stays absent, and the gate refuses it
    rather than reading silence as "no AI was used".
    """
    if not isinstance(body, dict):
        return None
    for key in ("ai_use", "attestation"):
        value = body.get(key)
        if isinstance(value, dict):
            return value
    return None


def _intigriti_attestation_material(profile: Dict[str, Any], record: Any) -> Dict[str, Any]:
    """What the operator read before this run: the program's policy, its automation
    rules, and its scope. Built here so the gate and the recording route hash the
    same three things."""
    from engine import attestations as attestation_model

    rules = getattr(record, "rules", None)
    requirements = getattr(rules, "requirements", None)
    headers = ((profile or {}).get("required_headers") or {}).get("headers") or {}
    header_text = " ".join("%s: %s" % (name, value) for name, value in sorted(headers.items()))
    return attestation_model.program_material(
        policy=getattr(rules, "description", "") or "",
        automation={
            "sentence": ((profile or {}).get("automation") or {}).get("sentence") or "",
            "rate": getattr(requirements, "automated_tooling", None),
            "header": header_text,
        },
        scope=[{"type": getattr(domain, "type_name", "") or "",
                "endpoint": getattr(domain, "identifier", "") or "",
                "in_scope": True}
               for domain in (getattr(record, "domains", ()) or ())],
    )


def _intigriti_attestation_gate(profile: Dict[str, Any], record: Any,
                                program: str) -> Dict[str, Any]:
    """The two attestations a run stands on, or the refusal that names the missing one."""
    from engine import attestations as attestation_model

    call = current_call()
    operator = str(getattr(call, "key_label", "") or "").strip()
    if not operator:
        raise ApiDenied(
            "unauthorized",
            "This run carries no verified operator identity, so there is nobody to attest.",
            403, {"reason": "operator_unknown"}, party=APP_GUARD)
    material = _intigriti_attestation_material(profile, record)
    api = attestation_model.Attestations()
    try:
        result = api.check(operator=operator, program=program,
                           program_material_current=material)
    except attestation_model.StoreUnavailable as exc:
        raise ApiDenied(
            "attestation_store_unavailable",
            "The attestation store is down, so this run cannot prove what it stands on: %s"
            % exc, 503, {"reason": "store_unavailable"}, party=APP_GUARD)
    if result.get("status") != attestation_model.VALID:
        raise ApiDenied(
            "attestation_required", str(result.get("sentence") or "An attestation is required."),
            403,
            {"layer": result.get("layer"), "reason": result.get("reason"),
             "changed": result.get("changed") or [],
             "operator": operator, "program": program}, party=APP_GUARD)
    # The program this run stands on, kept for the run record and for nothing
    # else: the query a key makes about its own attestation answers "has a run
    # used this", and this is the one place that knows which record the run
    # stood on, under exactly the program string the record is keyed by.
    call.fields["attestation_program"] = program
    return {
        "operator": operator,
        "layer": attestation_model.PROGRAM,
        "platform_version": (result.get("platform") or {}).get("version"),
        "platform_made_at": (result.get("platform") or {}).get("made_at"),
        "program_version": (result.get("program") or {}).get("version"),
        "program_made_at": (result.get("program") or {}).get("made_at"),
    }


def _intigriti_conduct_or_deny(body: Dict[str, Any],
                               program: Optional[str]) -> Optional[Dict[str, Any]]:
    """Ask Intigriti's code-of-conduct questions before an Intigriti run starts.

    HackerOne's gate is a prohibition read from a policy. Intigriti's is an
    attestation the researcher gives, because its code of conduct permits AI and
    then requires the finding to be one the researcher directly discovered,
    tested and understood, with any AI use disclosed. A run with no attestation
    is refused: the platform's own words are in the refusal, and the record it
    would have left is the record a report is written from.

    Returns the record to keep, or None when this is not an Intigriti run.
    """
    from engine import intigriti_conduct

    if _program_source(body) != "intigriti":
        return None
    profile, _record = _program_profile(body, program or "")
    if not intigriti_conduct.is_intigriti(profile):
        return None
    result = intigriti_conduct.verdict(_intigriti_attestation(body))
    if result.get("status") == intigriti_conduct.ALLOWED:
        # The answers are right; whether they are the answers this operator gave
        # for this version of this program is a second question, and the run does
        # not start until both hold.
        reference = _intigriti_attestation_gate(profile, _record, program or "")
        if reference:
            result = dict(result, attestation=reference)
    if result.get("status") != intigriti_conduct.ALLOWED:
        raise ApiDenied(
            "scope_denied",
            str(result.get("message") or "Intigriti's code of conduct is not answered for this run."),
            403,
            {
                "reason": result.get("reason"),
                "source": result.get("source"),
                "questions": [
                    {"id": item.get("id"), "question": item.get("question")}
                    for item in intigriti_conduct.questions()
                ],
            }, party=PROGRAM_SCOPE,
        )
    return intigriti_conduct.record_for_run(result)


def _bugcrowd_priority(value: Optional[str]) -> Optional[int]:
    """The priority number inside a platform severity value (`p3_moderate` -> 3)."""
    from engine import bugcrowd_vrt

    text = str(value or "").strip().lower()
    for number, level in bugcrowd_vrt.PRIORITIES.items():
        if text in (level["id"], level["api_value"]):
            return number
    if text == "p2_severe":
        return 2
    return None


def _bugcrowd_credentials():
    """The token and hacking platform this request carries, or None.

    Supplied per request from the browser and never stored: the token is the
    researcher's own, created on the platform, and this deployment keeps no copy
    of it. The platform (US or EU) is part of the credential because a token is
    valid on one platform only, and a request that names the wrong one is a 401
    that looks like a bad token.
    """
    from engine import bugcrowd_api

    token = (request.headers.get("X-Bugcrowd-Token")
             or os.environ.get(bugcrowd_api.TOKEN_ENV) or "").strip()
    if not token:
        return None
    platform = (request.headers.get("X-Bugcrowd-Platform")
                or os.environ.get(bugcrowd_api.PLATFORM_ENV) or "us").strip()
    return token, platform


def _require_bugcrowd_credentials():
    credentials = _bugcrowd_credentials()
    if credentials is None:
        from engine import bugcrowd_api

        raise ApiDenied(
            "invalid_request",
            "A Bugcrowd engagement needs the researcher's own API token, supplied with the "
            "request (header %s, or the environment variable %s on a self-hosted deployment)."
            % ("X-Bugcrowd-Token", bugcrowd_api.TOKEN_ENV),
            400,
            {"reason": "bugcrowd_credentials_required"},
        )
    return credentials


def _bugcrowd_failure(exc):
    """The platform's own error as the panel's refusal, without the token."""
    from engine import bugcrowd_api

    if isinstance(exc, bugcrowd_api.BugcrowdCredentialsRejected):
        return ApiDenied("upstream_unavailable", str(exc), 502,
                         {"reason": "bugcrowd_credentials_rejected"})
    if isinstance(exc, bugcrowd_api.BugcrowdForbidden):
        return ApiDenied("upstream_unavailable", str(exc), 502,
                         {"reason": "bugcrowd_forbidden"})
    if isinstance(exc, bugcrowd_api.BugcrowdNotFound):
        return ApiDenied("scope_denied", str(exc), 404, {"reason": "bugcrowd_not_found"}, party=PROGRAM_SCOPE)
    if isinstance(exc, bugcrowd_api.BugcrowdRateLimited):
        return ApiDenied("upstream_unavailable", str(exc), 429,
                         {"reason": "bugcrowd_rate_limited", "retry_after": exc.retry_after})
    return ApiDenied("upstream_unavailable", str(exc), 502, {"reason": "bugcrowd_unavailable"})


def _bugcrowd_engagement(credentials, reference: str):
    """The engagement a code or id names, from the list this account can see.

    The Hacker API has no lookup by code, so the list is the way in: it returns
    every engagement the account can join, and the code is matched against it.
    An engagement the account cannot see is not found here, which is the same
    answer the API gives.
    """
    from engine import bugcrowd_api

    token, platform = credentials
    wanted = str(reference or "").strip()
    try:
        listing = bugcrowd_api.fetch_engagements(token, platform=platform, limit=0)
    except bugcrowd_api.BugcrowdError as exc:
        raise _bugcrowd_failure(exc)
    for row in listing.get("engagements") or []:
        attributes = row.get("attributes") or {}
        if wanted in (str(row.get("id")), str(attributes.get("code")), str(attributes.get("name"))):
            return row
    raise ApiDenied(
        "scope_denied",
        "No engagement this Bugcrowd account can see matches %r. The Hacker API returns only the "
        "engagements the account can take part in, so an engagement it cannot see is not one this "
        "run may plan against." % wanted,
        404,
        {"reason": "bugcrowd_engagement_not_found"}, party=PROGRAM_SCOPE,
    )


def _bugcrowd_bundle(body: Dict[str, Any], program: str):
    """The engagement, its scope, its brief, and the profile built from them."""
    from engine import bugcrowd_api, bugcrowd_profile

    credentials = _require_bugcrowd_credentials()
    token, platform = credentials
    reference = str(body.get("program_id") or program or "").strip()
    if not reference:
        raise ApiDenied(
            "invalid_request",
            "A Bugcrowd engagement needs program_id (the engagement's id) or its code.",
            400,
            {"reason": "program_required"},
        )
    row = _bugcrowd_engagement(credentials, reference)
    engagement_id = str(row.get("id"))
    try:
        engagement = bugcrowd_api.fetch_engagement(engagement_id, token, platform=platform)
        scope = bugcrowd_api.fetch_scope(engagement_id, token, platform=platform)
        brief = bugcrowd_api.fetch_brief(engagement_id, token, platform=platform)
    except bugcrowd_api.BugcrowdError as exc:
        raise _bugcrowd_failure(exc)
    profile = bugcrowd_profile.build_profile(
        engagement.as_record(), scope, brief, platform=platform,
        handle=str(body.get("handle") or "").strip() or None,
    )
    scope_object = bugcrowd_api.scope_from(engagement, scope, brief, profile)
    return engagement, scope, brief, profile, scope_object


def _bugcrowd_lookup(reference: Optional[str] = None):
    """A scope lookup bound to the token in this request, or None.

    It has the same shape as the HackerOne and Intigriti lookups - one call, one
    scope object - so every route that already asks a lookup about a program
    keeps working, and the object it gets back carries the profile the gate reads.
    """
    if _bugcrowd_credentials() is None:
        return None

    def lookup(program: str):
        _engagement, _scope, _brief, _profile, scope_object = _bugcrowd_bundle(
            {"program_id": reference or program}, program)
        return scope_object

    return lookup


def _bugcrowd_profile(body: Dict[str, Any], program: str):
    """The profile a Bugcrowd run's gate and rate read."""
    _engagement, _scope, _brief, profile, _object = _bugcrowd_bundle(body, program)
    return profile, profile


def _bugcrowd_attestation(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The platform's answers this request carries, if any.

    Two keys are read because two callers exist: the panel sends `bugcrowd_attestation`,
    and a script that has already run the gate sends its `attestation` record.
    Neither is invented here: an absent attestation stays absent, and the gate
    refuses it rather than reading silence as "no AI was used, and somebody read
    the report".
    """
    if not isinstance(body, dict):
        return None
    for key in ("bugcrowd_attestation", "attestation"):
        value = body.get(key)
        if isinstance(value, dict):
            return value
    return None


def _bugcrowd_conduct_or_deny(body: Dict[str, Any],
                              program: Optional[str]) -> Optional[Dict[str, Any]]:
    """Ask Bugcrowd's questions before a Bugcrowd run starts.

    The platform's rule is not a prohibition and not a permission: a GenAI tool
    is allowed if the researcher reviews and validates the report, and automation
    is allowed if it stops when the target shows strain. So the gate asks for the
    review attestation and refuses a run that has none, and the stop condition
    travels on the gate as a rate and a trigger the runner enforces.
    """
    from engine import bugcrowd_conduct

    if _program_source(body) != "bugcrowd":
        return None
    profile, _record = _bugcrowd_profile(body, program or "")
    if not bugcrowd_conduct.is_bugcrowd(profile):
        return None
    result = bugcrowd_conduct.verdict(_bugcrowd_attestation(body))
    if result.get("status") != bugcrowd_conduct.ALLOWED:
        raise ApiDenied(
            "scope_denied",
            str(result.get("message") or "Bugcrowd's terms are not answered for this run."),
            403,
            {
                "reason": result.get("reason"),
                "source": result.get("source"),
                "questions": [
                    {"id": item.get("id"), "question": item.get("question")}
                    for item in bugcrowd_conduct.questions()
                ],
            }, party=PROGRAM_SCOPE,
        )
    return bugcrowd_conduct.record_for_run(result)


def _program_source(body: Dict[str, Any]) -> str:
    """Which platform the caller named for this program, if any."""
    value = str(body.get("program_source") or "").strip().lower()
    if not value:
        return ""
    if value not in ("hackerone", "intigriti", "bugcrowd"):
        raise ApiDenied(
            "invalid_request",
            "program_source must be 'hackerone', 'intigriti' or 'bugcrowd'.",
            400,
            {"reason": "unknown_program_source"},
        )
    return value


SOURCE_LABELS = {"hackerone": "HackerOne", "intigriti": "Intigriti", "bugcrowd": "Bugcrowd"}


def _resolve_source(body: Dict[str, Any]) -> str:
    """Which platform this request's program is on, or a refusal.

    A named source is used exactly as given. An unnamed one is defaulted to
    HackerOne only when nothing in the request could point at Intigriti: with an
    Intigriti token present, the same handle could live on either platform, and a
    scan verified against the platform the caller did not pick is the one thing a
    scope check must never do. So that case is refused and named, not guessed.
    """
    named = _program_source(body)
    if named:
        return named
    if _intigriti_credentials() is not None or _bugcrowd_credentials() is not None:
        raise ApiDenied(
            "invalid_request",
            "This request carries a program-source token, so program_source has to say which "
            "platform the program is on: 'hackerone', 'intigriti' or 'bugcrowd'. Nothing here is "
            "verified against a platform you did not name.",
            400,
            {"reason": "program_source_required"},
        )
    return "hackerone"


def _scope_lookup(body: Dict[str, Any], program: str):
    """The live scope lookup for this request's program, and the platform it is on.

    Every scan route goes through this, so a route cannot quietly ask HackerOne
    about a program the caller named as Intigriti (or the reverse).
    """
    source = _resolve_source(body)
    if source == "intigriti":
        pat, _username = _require_intigriti_credentials()
        reference = str(body.get("program_id") or program or "").strip()
        if not reference:
            raise ApiDenied(
                "invalid_request",
                "An Intigriti program needs program_id (the program's guid) or a handle.",
                400,
                {"reason": "program_required"},
            )
        return _intigriti_lookup(reference), source
    if source == "bugcrowd":
        reference = str(body.get("program_id") or program or "").strip()
        if not reference:
            raise ApiDenied(
                "invalid_request",
                "A Bugcrowd engagement needs program_id (the engagement's id) or its code.",
                400,
                {"reason": "program_required"},
            )
        return _bugcrowd_lookup(reference), source
    return _hackerone_lookup(), source


def _scan_eligibility(body: Dict[str, Any], program: str, profile: Any, source: str):
    """The eligibility decision this run is planned under, or None when it cannot be made.

    The decision is `engine.scan_eligibility.decision` and it is built from the platform's
    own program record read in this request - its state, its submission state, whether it
    pays bounties - plus the structured scope and the profile's reading of the policy. It
    is never assembled from the profile alone: a policy that permits scanning is not
    evidence that the program is taking reports, and a decision built from half the
    evidence would say it had read fields it never read.

    None means no decision could be made, and the run path refuses on that with
    `eligibility_not_decided`. Nothing here falls back to allowed: a refusal that names
    the missing read is the answer, and an assumed permission is the defect these gates
    exist to stop.
    """
    from engine import hackerone_api, scan_eligibility

    if not program:
        return None
    if str(source or "").strip().lower() not in ("", "hackerone"):
        # The other platforms' program records do not carry HackerOne's fields, and a
        # decision built from them would name evidence nobody read. No decision.
        return None
    credentials = _hackerone_credentials()
    if not credentials:
        return None
    username, token = credentials
    try:
        detail = hackerone_api.fetch_program_detail(program, username, token, fresh=True)
    except hackerone_api.HackerOneError:
        # An unreadable program record is not a decision either. The refusal says so.
        return None
    assets = detail.get("assets") or []
    return scan_eligibility.decision(
        program,
        {"handle": detail.get("handle") or program,
         "state": detail.get("state"),
         "submission_state": detail.get("submission_state"),
         "offers_bounties": detail.get("offers_bounties")},
        profile,
        assets,
        texts={program: detail.get("policy") or ""},
        verified_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


def _program_profile(body: Dict[str, Any], program: str):
    """The profile this run's gate and rate read, from the source the caller named.

    An Intigriti program's rules of engagement are fields, so its profile is
    built here rather than read from config/program_profiles.json. A program
    whose source is not named keeps the existing path: a profile if one has been
    read for the handle, and the keyword rules when none has.
    """
    from engine import intigriti_api, intigriti_profile, program_profiles

    source = _program_source(body)
    if source == "bugcrowd":
        return _bugcrowd_profile(body, program)
    if source != "intigriti":
        return program_profiles.get_profile(program) if program else None, None
    credentials = _require_intigriti_credentials()
    pat, username = credentials
    program_id = str(body.get("program_id") or program or "").strip()
    if not program_id:
        raise ApiDenied(
            "invalid_request",
            "An Intigriti program needs program_id (the program's guid) or a handle.",
            400,
            {"reason": "program_required"},
        )
    try:
        record, _scope = intigriti_api.fetch_program_bundle(program_id, pat)
    except intigriti_api.IntigritiError as exc:
        raise _intigriti_failure(exc)
    return intigriti_profile.build_profile(record, username=username), record


def _identification_handle(body: Dict[str, Any], source: str) -> Optional[str]:
    """The researcher's own name on the platform the program is on.

    A program's required header is written with a <username> placeholder, and the
    username is the one belonging to the platform that asked for it.
    """
    if source == "intigriti":
        credentials = _intigriti_credentials()
        return credentials[1] if credentials else None
    if source == "bugcrowd":
        # The Hacker API exposes no handle, so the researcher's own is whatever
        # they send; an absent one is a gap the profile names, not a guess.
        return str(body.get("handle") or "").strip() or None
    return _hackerone_handle(body)


def _run_profile(body: Dict[str, Any], program: str, scope: Any, source: str):
    """The profile a run's identification is built from.

    A scope that carries its own profile (Intigriti) is used as it came; a
    HackerOne program's profile is the one a person read and committed.
    """
    attached = getattr(scope, "profile", None) if scope is not None else None
    if attached:
        return attached
    if source == "intigriti":
        profile, _record = _program_profile(body, program)
        return profile
    if not program:
        return None
    from engine import program_profiles

    return program_profiles.get_profile(program)


def _run_headers(profile: Optional[Dict[str, Any]], body: Dict[str, Any], source: str,
                 program: Optional[str] = None) -> Dict[str, str]:
    """The identification headers every request in this run must carry.

    A header the run cannot form is a refusal, not a run that goes out
    unidentified: the program asked to be able to tell this traffic apart.

    A program can have an identification record without a policy profile - the
    header it asks for is one fact, and the policy is a reading of everything
    else - and that record is what closes this run.

    A program with neither has its policy read here, exactly as the single-tool
    route reads it: no header goes out unless this run read the policy and found
    it asks for none. A read that fails refuses with its reason and never falls
    back to a reading taken earlier. The cost is one program-detail fetch per run
    on a program nobody has profiled, which is the same call the panel makes when
    a program is opened; it is paid once per run, not once per host, and only for
    programs that have no profile and no record.
    """
    block = _identification_block(
        body, program, source, profile, _identification_handle(body, source)
    )
    if block.get("problems"):
        raise _identification_denied(block)
    return dict(block.get("headers") or {})


def _identification_denied(block: Dict[str, Any]) -> "ApiDenied":
    """The refusal for an identification block that carries a problem.

    Two sentences, not one. A program whose policy states a header and whose run
    cannot form it is a different fact from a run whose identification was never
    established, and the message says which: the first is the program's
    requirement, the second is this run's gap.
    """
    from engine import program_profiles

    problems = "; ".join(block.get("problems") or [])
    state = block.get("state")
    if state in (program_profiles.STATE_POLICY_REQUIRES,
                 program_profiles.STATE_IDENTIFICATION_RECORDED):
        message = "this program requires a header this run cannot form: %s" % problems
    else:
        message = "identification was not established: %s" % problems
    detail: Dict[str, Any] = {
        "reason": "program_header_unreadable",
        "problems": block.get("problems") or [],
        "identification_state": state,
    }
    if block.get("snapshot"):
        detail["snapshot"] = block["snapshot"]
    if block.get("quotes"):
        detail["quotes"] = block["quotes"]
    return ApiDenied("scope_denied", message, 403, detail, party=PROGRAM_SCOPE)


def _policy_snapshot(result: Dict[str, Any]) -> Dict[str, Any]:
    """The policy text this run read, hashed, so the record cites what it acted on.

    The same assembly the badge cache hashes - prose policy, in-scope and
    out-of-scope identifiers - so a run's snapshot and a badge's hash are the
    same measurement of the same text rather than two numbers to reconcile.
    """
    from engine import program_automation

    text = program_automation.policy_text(
        policy=result.get("policy"),
        in_scope=[asset.get("asset_identifier") for asset in result.get("assets") or []
                  if isinstance(asset, dict)],
        out_of_scope=[asset.get("asset_identifier") for asset in result.get("exclusions") or []
                      if isinstance(asset, dict)],
    )
    return {
        "sha256": program_automation.policy_hash(text),
        "read_at": contract.utc_now(),
        "source": result.get("policy_source") or result.get("details_source") or "program",
    }


def _identification_from_brief(brief: Dict[str, Any],
                               snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """One brief's identification answer, with the snapshot it was read from.

    The same item the badge is built from, read the same way: a policy that names
    a header is a requirement this run cannot form, and a policy that names none
    is a measurement rather than an unknown.
    """
    from engine import program_profiles

    item = next(
        (entry for entry in (brief or {}).get("items") or []
         if isinstance(entry, dict) and entry.get("id") == "required_identification"),
        {},
    )
    quotes = [quote for quote in (item.get("quotes") or []) if quote]
    if item.get("quote") and item["quote"] not in quotes:
        quotes.insert(0, item["quote"])
    if quotes:
        return {
            "headers": {},
            "problems": [program_profiles.IDENTIFICATION_NAMED_IN_PROSE],
            "state": program_profiles.STATE_IDENTIFICATION_NAMED_IN_PROSE,
            "snapshot": snapshot,
            "quotes": quotes[:2],
        }
    return {
        "headers": {},
        "problems": [],
        "state": program_profiles.STATE_POLICY_READ_SILENT,
        "snapshot": snapshot,
    }


def _identification_from_policy(program: str, source: str,
                                handle: Optional[str]) -> Dict[str, Any]:
    """The identification answer, read from the program's policy for this run.

    The list's badge is a reading of a policy text somebody fetched earlier. A run
    cannot stand on that: the snapshot it will cite has to be the text read for
    it, so this reads the policy now, through the same call that builds the badge,
    and reads the same item - `required_identification` - out of the same brief.
    That is what keeps the list and the gate from disagreeing again.

    A read that fails refuses with its reason. It never falls back to a reading
    taken earlier: a stale cache answering for a policy nobody just read is the
    same false assertion in a quieter form.
    """
    from engine import hackerone_api, program_profiles

    if source != "hackerone":
        # An engagement can carry the policy text it was authorised by. That text
        # is the document this run stands on, so it is read here like any other:
        # a run whose engagement carries no policy has not had its policy read,
        # and that is a refusal rather than an unidentified run.
        text = _policy_from_engagement(program)
        if not text:
            return program_profiles.required_headers(None, handle=handle, program=program)
        from engine import program_automation, program_brief

        brief = program_brief.build(text, [], read_ok=True, truncated=False, handle=program)
        snapshot = {
            "sha256": program_automation.policy_hash(text),
            "read_at": contract.utc_now(),
            "source": "the policy text this program's engagement carries",
        }
        return _identification_from_brief(brief, snapshot)
    try:
        username, token = _require_hackerone_credentials()
    except ApiDenied as denied:
        # A deployment with no key cannot read the policy, so this run cannot
        # answer the identification question. That is a refusal about the run,
        # not a bad request: the reason travels with it.
        return {
            "headers": {},
            "problems": ["the policy could not be read for this run (%s)" % denied.message],
            "state": program_profiles.STATE_POLICY_READ_FAILED,
        }
    try:
        result = hackerone_api.fetch_program_detail(program, username, token, fresh=True)
    except hackerone_api.HackerOneError as exc:
        return {
            "headers": {},
            "problems": ["the policy could not be read for this run (%s)" % exc],
            "state": program_profiles.STATE_POLICY_READ_FAILED,
        }
    if not (result or {}).get("policy"):
        return {
            "headers": {},
            "problems": ["this program publishes no policy text to read"],
            "state": program_profiles.STATE_POLICY_READ_FAILED,
        }
    return _identification_from_brief(
        (result or {}).get("brief") or {}, _policy_snapshot(result))


def _identification_block(body: Dict[str, Any], program: Optional[str], source: str,
                          profile: Optional[Dict[str, Any]],
                          handle: Optional[str]) -> Dict[str, Any]:
    """This run's identification answer: profile, record, or the policy read now."""
    from engine import program_profiles

    if profile or program_profiles.identification_record(program) is not None:
        return program_profiles.required_headers(profile, handle=handle, program=program)
    if not program:
        return program_profiles.required_headers(None, handle=handle, program=None)
    return _identification_from_policy(program, source, handle)


def _hackerone_lookup():
    """A scope lookup bound to the credentials in this request, or None."""
    from engine import hackerone_api

    credentials = _hackerone_credentials()
    if credentials is None:
        return None
    username, token = credentials

    def lookup(program: str):
        return hackerone_api.fetch_program_scope(program, username, token)

    return lookup


def _scope_mode(body: Dict[str, Any]) -> str:
    """How the caller wants the scope decided.

    "program" means a program is selected in the panel: the target must match
    that program's scope as HackerOne returns it for this request, and nothing
    else is acceptable. Anything else keeps the existing paths.
    """
    value = str(body.get("scope_mode") or "").strip().lower()
    if not value:
        return "standard"
    if value not in ("program", "standard"):
        # A mode this build does not know must not quietly become the looser
        # path: a typo would then turn a strict request into a checked one.
        raise ApiDenied(
            "invalid_request",
            "scope_mode must be 'program' or 'standard'.",
            400,
            {"reason": "invalid_scope_mode"},
        )
    return value


def _allow_attested(body: Dict[str, Any]) -> bool:
    value = body.get("allow_attested")
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes")


def _declared_entry(body: Dict[str, Any]) -> Optional[str]:
    """The in-scope entry the caller says it is scanning under, if any."""
    raw = body.get("scope_entry")
    if raw is None:
        return None
    if isinstance(raw, dict):
        raw = raw.get("value")
    text = str(raw).strip()
    return text or None


def _record(
    call: Any,
    tool: Optional[Dict[str, Any]],
    target: Optional[str],
    status: str,
    http_status: int,
    verdict: Any,
    hackerone_handle: Optional[str] = None,
    program_headers: Optional[Dict[str, str]] = None,
    identification: Optional[str] = None,
) -> None:
    """Write the run record for one tool run.

    The record carries the headers the run sent, by name and value, not only the
    HackerOne handle: a report made from this run has to be able to show what
    identified its traffic, and the validation summary is a different record.

    It also carries the verdict, and it is the one field this record will not be
    written without. `verdict` is the whole verdict block a payload carries, so
    the reason travels with the word rather than being reconstructed later from
    a status field that means something else.
    """
    from engine import program_headers as program_headers_module

    block = verdict if isinstance(verdict, dict) else {"verdict": verdict}
    owner = _owner_of(call)
    if owner is not None:
        # What this key did, kept where the owner can read it back: the label,
        # the tool, the target, when, and how the run ended. A record, not a
        # monitor - nothing reads a caller's result on his behalf.
        usage_book().record(
            kind="run", label=owner.get("label"), caller_id=owner.get("id"),
            route=request.endpoint, tool=(tool or {}).get("id"), target=target,
            outcome=status, http_status=http_status,
            verdict=block.get("verdict"), scan_id=call.scan_id,
        )
        call.fields["usage_recorded"] = True
    # The attestation this run stood on learns that a run used it. Here rather
    # than at the gate: this is the line after which the run exists.
    _stamp_attestation_run(call)
    authorization = call.authorization
    audit.record_run(
        scan_id=call.scan_id,
        key_label=call.key_label,
        program=authorization.program if authorization else None,
        scope_entry=authorization.scope_entry if authorization else None,
        verification=authorization.verification if authorization else None,
        attested_by=authorization.attested_by if authorization else None,
        tool_id=(tool or {}).get("id"),
        tool_version=registry().version_of(tool) if tool else None,
        target=target,
        status=status,
        http_status=http_status,
        verdict=block.get("verdict"),
        verdict_reason=str(block.get("reason") or ""),
        extra={
            "hackerone_handle": hackerone_handle,
            # By value where the value is the identification, by name and a
            # digest where the value is a credential.
            "program_headers": program_headers_module.record_safe(program_headers),
            # Which identification state the run was in, in one sentence: the
            # four are different facts and an empty header list says none of them.
            "identification": identification,
            # The scope, class and time the middle verdict is about travel with
            # the word, so a record that says no finding in the checked scope can
            # still say which scope.
            "verdict_limits": block.get("limits"),
            "scope_mode": authorization.scope_mode if authorization else None,
            "asset": authorization.asset if authorization else None,
            # A run that stood on a last-known permission says so here, with the
            # sentence the caller accepted. Scope verification is separate.
            "rule_attestation": authorization.rule_attestation if authorization else None,
            # Intigriti's code of conduct asks the researcher, not the program:
            # what was attested travels with the run, in the researcher's words,
            # so a report written later can carry the disclosure it was written
            # under instead of a summary of it.
            "intigriti_conduct": (call.fields or {}).get("intigriti_conduct"),
            # Bugcrowd asks a different question, and its answer travels the same
            # way: what the researcher attested, and the stop condition the run
            # carried, so a report written later can say what it was written under.
            "bugcrowd_conduct": (call.fields or {}).get("bugcrowd_conduct"),
            "bugcrowd_runtime": (call.fields or {}).get("bugcrowd_runtime"),
        },
    )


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


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scope_asset(call) -> Dict[str, Any]:
    """The scope entry a run was authorised against, for the finding's asset block."""
    authorization = getattr(call, "authorization", None)
    if authorization is None:
        return {}
    return {
        "program": authorization.program,
        "type": authorization.scope_entry_type,
        "value": authorization.scope_entry,
        "verification": authorization.verification,
    }


def _tool_payload(tool: Dict[str, Any], result: Dict[str, Any],
                  target: Optional[str] = None,
                  asset: Optional[Dict[str, Any]] = None,
                  scan_id: Optional[str] = None) -> Dict[str, Any]:
    """The machine-readable result of one tool run.

    The status is the tool's own when it reports one: a check that could not run
    is "not_checked", never a clean result, and the terminal line and the summary
    both read this field.

    The findings are the result; stdout is kept beside them as evidence. A tool
    that found nothing contributes an empty list, not a log line.
    """
    parsed = _parse_stdout(result.get("stdout", ""))
    status = result.get("status")
    if isinstance(parsed, dict):
        own = str(parsed.get("status") or "").strip().lower()
        if own in ("error", "failed", "timeout", "not_checked"):
            status = "not_checked"
        elif own == "partial" and status == "ok":
            status = "partial"
        elif parsed.get("error") and status == "ok":
            status = "not_checked"
    payload = {
        "tool_id": tool.get("id"),
        "tool_version": registry().version_of(tool),
        "status": status,
        "exit_code": result.get("exit_code"),
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr", ""),
        "parsed": parsed,
        "timed_out": result.get("timed_out", False),
        "missing_dependency": result.get("missing_dependency"),
        # Measured, or null with the reason. A default of zero here is how every
        # durable record came to say a run took no time.
        "duration_ms": result.get("duration_ms"),
        "duration_unknown_reason": result.get("duration_unknown_reason") or (
            "not_measured" if result.get("duration_ms") is None else None),
        "started_at": result.get("started_at"),
        "finished_at": result.get("finished_at"),
    }
    # The container's rules are applied once, here, where every payload passes.
    # They run after the findings are built and after a proven callback has been
    # folded in, because both are findings and both need the same gate; running
    # them earlier, as this call site once did, applied them to nothing. The kind
    # is normalised at the boundary, each finding gets the pair its tool recorded,
    # and the rows that cannot be promoted are kept as labelled diagnostics. Both
    # destinations downstream - the response and the run record - read the same
    # split, so a row cannot be filtered in one and kept in the other.
    if result.get("stdout_truncated"):
        payload["stdout_truncated"] = True
    if result.get("stderr_truncated"):
        payload["stderr_truncated"] = True
    if result.get("message"):
        payload["message"] = result["message"]
    # What the tool said about its own traffic and its own doubts travels with
    # the payload. Without these two the hunt loop could not tell a proven
    # finding-free answer from silence: it asks for `requests_sent`, and a tool
    # that reports it had it dropped here, so every clean verdict was
    # unreachable through the pipeline while the tool itself was fine.
    if isinstance(parsed, dict):
        for key in ("requests_sent", "files_examined", "bytes_examined", "diagnostics"):
            if key in parsed:
                payload[key] = parsed[key]
    payload["findings"] = findings_model.from_tool_output(
        {"id": tool.get("id"), "version": payload.get("tool_version")},
        target or "",
        parsed,
        asset=asset,
        seen_at=_now_iso(),
    )
    callback = result.get("callback")
    if isinstance(callback, dict):
        # The tool said what it sent; the engine asked whether it came back.
        # Both halves travel with the payload. A proven callback becomes one
        # finding of the kind the tool named; one that never came back is a
        # sentence in the result and never a finding.
        payload["callback"] = callback
        if callback.get("proven"):
            before = list(payload["findings"])
            upgraded = _with_callback_evidence(before, callback)
            # A tool that already reports the finding the callback proves keeps
            # that one finding. Only a run whose own output carries nothing gets
            # the engine's: one callback is one finding, not two.
            carried = any(left is not right for left, right in zip(before, upgraded))
            payload["findings"] = upgraded
            if not carried:
                proof = findings_model.from_callback(
                    callback,
                    {"id": tool.get("id"), "version": payload.get("tool_version")},
                    target or "",
                    asset=asset,
                    seen_at=_now_iso(),
                )
                if proof:
                    payload["findings"] = payload["findings"] + [proof]
        else:
            payload["diagnostics"] = list(payload.get("diagnostics") or []) + [
                {
                    "check": "callback:%s" % (callback.get("host") or ""),
                    "message": _callback_sentence(callback),
                }
            ]
    # The pair, then the gate: every finding whose tool recorded an exchange
    # carries it, and only then is a row asked whether it may be promoted.
    payload["findings"] = container.attach_pairs(
        payload.get("findings") or [],
        scan_id=str(scan_id or ""),
        tool_id=tool.get("id") or "",
        tool_version=str(payload.get("tool_version") or ""),
        captured_at=_now_iso(),
    )
    parts = container.split(payload.get("findings"))
    payload["findings"] = parts["findings"]
    demoted = parts["diagnostics"]
    diagnosis = failures.diagnose(
        tool=tool,
        status=status or "ok",
        exit_code=result.get("exit_code"),
        stdout=result.get("stdout"),
        stderr=result.get("stderr"),
        parsed=parsed if isinstance(parsed, dict) else {},
        missing_dependency=result.get("missing_dependency"),
        timeout_seconds=runner.timeout_seconds(),
    )
    payload["diagnosis"] = diagnosis
    # A demoted row stays visible with its reason; the tool's own reported failures
    # keep their place beside it rather than replacing it.
    payload["diagnostics"] = list(demoted) + list(
        findings_model.diagnostics_from_tool_output(parsed))
    payload["summary"] = failures.summary_line(
        findings=payload["findings"], status=status or "ok", diagnosis=diagnosis,
        subject=tool.get("id") or "the tool", diagnostics=payload["diagnostics"],
    )
    payload["no_findings_line"] = failures.no_findings_line(
        findings=payload["findings"],
        diagnostics=payload["diagnostics"],
        diagnosis=diagnosis,
        subject=tool.get("id") or "the tool",
    )
    payload["stdout_lines"] = failures.line_count(result.get("stdout"))
    payload["stderr_lines"] = failures.line_count(result.get("stderr"))
    payload["stderr_errors"] = failures.error_count(result.get("stderr"))
    payload["error_label"] = failures.output_label(result.get("stderr"))
    if scan_id:
        payload["trace"] = {"scan_id": scan_id, "duration_ms": payload.get("duration_ms")}
    # The verdict every result leaves with: what this run was worth, decided from
    # the payload above and not from the tool's own word. A result that examined
    # nothing leaves as not-checked, and that is the word the record carries and
    # the panel shows (engine/verdict.py). The target travels with it because the
    # middle verdict is about the surface that was checked, and a run that cannot
    # name it cannot claim that verdict.
    verdict_model.attach(payload, tool=tool, surface=target)
    return payload


def _callback_sentence(callback: Dict[str, Any]) -> str:
    """What happened to a callback that did not come back, in words.

    "Sent and never came back" and "the service could not be asked" are
    different facts, and neither is "no finding".
    """
    host = callback.get("host") or "the callback host"
    reason = str(callback.get("reason") or "")
    if reason == "callback_service_unavailable":
        return (
            "A callback was sent to %s, and the callback service could not be asked whether "
            "it arrived (%s). That is unproven, not clean." % (host, callback.get("message") or "no answer")
        )
    if reason == "not_sent":
        return "The tool named a callback host but reported that it sent nothing to it."
    if reason == "no_interaction":
        return (
            "A callback was sent to %s and the only interactions that came back were for "
            "another host, so this one is unproven." % host
        )
    return (
        "A callback was sent to %s and never came back, so the blind check is unproven. "
        "That is not the same as no weakness." % host
    )


def _with_callback_evidence(findings: List[Dict[str, Any]],
                            callback: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Attach the interaction to the findings that used that host.

    A finding that names the callback host, or carries one of the payloads that
    did, is the finding the interaction proves. One that names neither is left
    as it was: a callback proves the payload it carried, not every finding in
    the same run.
    """
    host = str(callback.get("host") or "")
    payloads = [str(item) for item in (callback.get("payloads") or []) if item]
    interaction = callback.get("interaction") or {}
    if not host:
        return findings
    evidence = {
        "kind": "callback",
        "label": "out-of-band callback from %s" % (interaction.get("remote_address") or "the target"),
        "excerpt": (
            "%s %s reached %s"
            % (
                (interaction.get("protocol") or "request").upper(),
                (interaction.get("request_line") or "").strip()[:200],
                host,
            )
        ).strip(),
    }
    upgraded: List[Dict[str, Any]] = []
    for finding in findings:
        blob = json.dumps(finding)
        if host in blob or any(payload and payload in blob for payload in payloads):
            item = dict(finding)
            items = list(item.get("evidence") or [])
            items.append(evidence)
            item["evidence"] = items[-5:]
            item["confidence"] = "certain"
            upgraded.append(item)
        else:
            upgraded.append(finding)
    return upgraded


def _require_scope(tool: Dict[str, Any], argv: List[str], scope_hosts: Optional[List[str]]) -> None:
    """The host this run names has to be inside the list the run was approved for.

    Two refusals, and they are different: a run that reaches a host and was handed no
    list at all, and a run whose host is not on the list it was handed. Checking only
    that an argument arrived would accept a run whose list says one host and whose
    arguments say another, which is the gap this closes. An offline tool reaches no
    host, so it has nothing to place on a list.
    """
    if not has_app_context():
        return
    from engine import program_rules

    if program_rules.tool_class(tool.get("id")) == program_rules.CLASS_OFFLINE:
        return
    hosts: List[str] = []
    for target in _targets_in(argv or []):
        try:
            host = extract_host(target)
        except ScopeError:
            continue
        if host and host not in hosts:
            hosts.append(host)
    if not hosts:
        # Nothing that reads as a host: the tool decides what it reaches, and the
        # guard in the child refuses every connection rather than reading an absent
        # list as no limit. There is nothing here to place on a list.
        return
    approved = [str(entry) for entry in (scope_hosts or [])]
    if not approved:
        raise ApiDenied(
            "scope_not_approved",
            "This run names a host and was handed no approved scope list, so there is "
            "nothing for the guard to allow. A run that reaches a host is approved for "
            "that host before it starts.",
            403,
            {"tool_id": tool.get("id"), "hosts": hosts},
        )
    outside = [host for host in hosts if host not in approved]
    if outside:
        raise ApiDenied(
            "scope_not_approved",
            "This run names %s, which is not on the scope list it was approved for."
            % ", ".join(outside),
            403,
            {"tool_id": tool.get("id"), "hosts": hosts, "outside": outside,
             "approved": approved},
        )


def _require_operation(tool: Dict[str, Any]) -> None:
    """A key may run the tools its operation set names, and nothing else.

    The check sits in `_run_one` because that function is the one place a registered
    tool is started: every route that runs a tool reaches it, so a route added
    tomorrow inherits the check rather than having to remember it. A caller with no
    request context - a script, or a test calling the runner directly - has no key,
    and a key's set is not a rule about processes.
    """
    if not has_app_context():
        return
    call = g.get("api_call")
    if call is None:
        return
    denial = ops_model.Ops().denial(getattr(call, "key_label", None), tool.get("id"))
    if denial:
        raise ApiDenied(denial["code"], denial["message"], 403, denial["detail"])


def _run_one(
    tool: Dict[str, Any], argv: List[str], hackerone_handle: Optional[str] = None,
    extra_env: Optional[Dict[str, str]] = None,
    program_headers: Optional[Dict[str, str]] = None,
    scope_hosts: Optional[List[str]] = None,
    scope_list_name: Optional[str] = None,
) -> Dict[str, Any]:
    _require_operation(tool)
    _require_scope(tool, argv, scope_hosts)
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
    return runner.run_tool(script, argv, hackerone_handle=hackerone_handle,
                           extra_env=extra_env, program_headers=program_headers,
                           scope_hosts=scope_hosts,
                           # These hosts were read from the run's own arguments,
                           # so the list that refuses is the run's target list and
                           # a refusal says so.
                           scope_list_name=scope_list_name or _net_guard().TARGET_LIST)


def history_book():
    """The run history on the deployment's state store.

    Built per call, not cached: the store is chosen from the environment, and a
    cached book would keep pointing at whichever configuration it first saw.
    """
    try:
        return history.History()
    except history.HistoryError as exc:
        raise ApiDenied("state_unavailable", str(exc), 503)


def usage_book():
    """The usage record on the deployment's state store, built per call."""
    return usage_model.Usage()


def idempotency_book():
    """The idempotency record on the deployment's state store, built per call."""
    return idempotency_model.Idempotency()


def _idempotent_denied(decision: str, record: Dict[str, Any], key: str,
                       digest: str) -> ApiDenied:
    """The refusal a repeated key gets when it is not an answer.

    Three cases, three names, because a caller has to be able to tell them apart:
    the key is already answering a different request (conflict), the same request
    is still running (in_progress), or the same request was accepted and nothing
    says how it ended (unknown). The key itself is not echoed: the record holds a
    hash of it, and the refusal quotes the same fingerprint the record can be
    looked up by.
    """
    fingerprint = str(record.get("key_sha256") or "")[:12]
    if decision == "conflict":
        return ApiDenied(
            "idempotency_conflict",
            "This %s is already bound to a different request (%s against %s). Use a new "
            "key for a new request, or resend the request this key belongs to."
            % (idempotency_model.HEADER, record.get("tool") or "a tool",
               record.get("scan_id") or "a scan"),
            409,
            {
                "key_fingerprint": fingerprint,
                "existing_scan_id": record.get("scan_id"),
                "existing_digest": record.get("digest"),
                "given_digest": digest,
                "existing_state": record.get("state"),
            },
        )
    if decision == "unknown":
        return ApiDenied(
            "idempotency_unknown",
            "This %s was accepted for this request as %s and nothing recorded how it ended, "
            "so whether it ran is unknown. The run it started is %s; nothing here re-runs it "
            "until that state is settled, and the key stops answering for it at %s under the "
            "idempotency-key-ttl policy. Resend with a new key only if you accept that the "
            "first attempt may have sent traffic."
            % (idempotency_model.HEADER, record.get("scan_id") or "a scan",
               record.get("scan_id") or "unknown", idempotency_model.expires_at(record) or "expiry"),
            409,
            {
                "key_fingerprint": fingerprint,
                "scan_id": record.get("scan_id"),
                "run_id": record.get("run_id"),
                "accepted_at": record.get("at"),
                "state": idempotency_model.UNKNOWN,
                "expiry_policy": "idempotency-key-ttl",
                "expires_at": idempotency_model.expires_at(record),
            },
        )
    return ApiDenied(
        "idempotency_in_progress",
        "This %s is running for this request now: the run is %s, its state is %s, and it "
        "started at %s. Follow that run rather than starting a second one; the key stops "
        "answering for it at %s under the idempotency-key-ttl policy."
        % (idempotency_model.HEADER, record.get("scan_id") or "unknown",
           record.get("state") or "accepted", record.get("at") or "unknown",
           idempotency_model.expires_at(record) or "expiry"),
        409,
        {
            "key_fingerprint": fingerprint,
            "scan_id": record.get("scan_id"),
            "run_id": record.get("run_id"),
            "accepted_at": record.get("at"),
            "state": record.get("state"),
            "expiry_policy": "idempotency-key-ttl",
            "expires_at": idempotency_model.expires_at(record),
        },
    )


def _idempotent_http_status(result: Dict[str, Any]) -> int:
    """The status the caller was given, kept so a replay can say what happened."""
    if result.get("status") == "ok":
        return 200
    if result.get("status") == "timeout":
        return 504
    return 500


def _idempotency_key() -> Optional[str]:
    """The caller's word for this request, if they gave one.

    A header rather than a body field: the body is the tool's arguments, and a
    field there would be one more thing a tool could be handed by accident. The
    length bounds are refusals rather than truncations - a key nobody can quote
    back is not a key - and an over-long one is a bad request, not a run.
    """
    raw = request.headers.get(idempotency_model.HEADER) or ""
    key = raw.strip()
    if not key:
        return None
    if len(key) < 8 or len(key) > 200:
        raise ApiDenied(
            "invalid_request",
            "%s must be between 8 and 200 characters; %d given."
            % (idempotency_model.HEADER, len(key)),
            400,
        )
    return key


def _idempotent_sentence(call) -> Optional[str]:
    """The sentence of policy this request stands on, as the gates read it.

    It is part of the digest because two runs against the same host under two
    different sentences are two different claims about what the program allows,
    and a caller who re-read the policy should get a run under the new reading
    rather than the old run's answer.
    """
    fields = getattr(call, "fields", None) or {}
    for name in ("policy_gate", "step_policy"):
        block = fields.get(name) or {}
        sentence = block.get("sentence") if isinstance(block, dict) else None
        if sentence:
            return str(sentence)
    return None


def first_results():
    """The first-verified-result record, built per call."""
    return first_result_model.FirstResult()


def _owner_of(call) -> Optional[Dict[str, Any]]:
    """Who this request belongs to, as a run record writes it.

    A request with no key label is not a caller: it is the admin view or an open
    route, and neither of them owns a run. None is what makes a read unfiltered
    for the admin view, so this is the one place the difference is decided.
    """
    label = str(getattr(call, "key_label", "") or "").strip()
    if not label:
        return None
    return {"id": getattr(call, "caller_id", None) or "key:" + label, "label": label}


def _usage_refusal(call, denied) -> None:
    """One usage entry for an authenticated call that was refused.

    Written by the route decorator rather than here when the refusal happened
    before the view ran; this is the form the app calls when a view refuses.
    """
    owner = _owner_of(call)
    if owner is None:
        return
    usage_book().record(
        kind="refused", label=owner.get("label"), caller_id=owner.get("id"),
        route=request.endpoint, tool=getattr(call, "tool_id", None),
        target=(call.fields or {}).get("usage_target"),
        outcome=(denied.detail or {}).get("reason") or denied.code,
        http_status=denied.http_status, scan_id=call.scan_id,
    )
    call.fields["usage_recorded"] = True


def _stamp_attestation_run(call) -> None:
    """Stamp the attestation this run stood on, so its owner can read that it ran.

    Written where the run is recorded, not where the gate passes: a run the gate
    admitted and that then failed never became a run, and a stamp at the gate
    would tell its owner it had. The program is the one the gate read, kept in
    the call's own fields; a run with no attestation has nothing to stamp.

    A stamp that cannot be written is not a failed run: the run already happened,
    and its owner reading "not run" is a smaller wrong than losing the result.
    """
    fields = call.fields if isinstance(call.fields, dict) else {}
    program = str(fields.get("attestation_program") or "").strip()
    operator = str(getattr(call, "key_label", "") or "").strip()
    if not program or not operator or fields.get("attestation_stamped"):
        return
    from engine import attestations as attestation_model

    try:
        attestation_model.Attestations().mark_run(operator=operator, program=program)
        fields["attestation_stamped"] = True
    except Exception:  # noqa: BLE001 - a stamp must never cost a run
        pass


def _note_first_result(call, tools: List[Dict[str, Any]], run_id: Optional[str]) -> None:
    """Keep this caller's first verified result, the day it happened.

    Called with the run's per-tool verdicts. A not-checked run does not move the
    threshold, and a record that cannot be written must not fail a run: the
    threshold is a fact about the caller, not part of their result.
    """
    owner = _owner_of(call)
    if owner is None or not owner.get("label"):
        return
    for item in tools or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("verdict") or "") not in verdict_model.BILLABLE:
            continue
        try:
            first_results().record(
                caller_id=owner.get("id"), label=owner["label"], run_id=run_id,
                verdict=item.get("verdict"), at=_now_iso(),
            )
        except Exception:  # noqa: BLE001 - the threshold never fails a run
            pass
        return


def _memo_lookup(lookup: Any) -> Any:
    """A scope lookup that asks about a program once per request.

    The policy a run keeps is the same read the run gate made, so it must not
    cost a second HackerOne call for the same program.
    """
    if lookup is None:
        return None
    cache: Dict[str, Any] = {}

    def memo(program: str):
        key = str(program or "")
        if key not in cache:
            cache[key] = lookup(program)
        return cache[key]

    return memo


def _session_store() -> "sessions.SessionStore":
    try:
        return sessions.SessionStore()
    except sessions.SessionError as exc:
        raise ApiDenied("session_unavailable", exc.message, 503, {"reason": exc.code})


def artefact_storage() -> "artefacts.StorageProvider":
    """The storage provider, or a refusal that names the decision outstanding."""
    try:
        return artefacts.storage_from_env()
    except artefacts.ArtefactError as exc:
        raise ApiDenied(exc.code, exc.message, exc.http_status, {"reason": exc.code})


def _artefact_book() -> "artefacts.ArtefactBook":
    try:
        return artefacts.ArtefactBook()
    except Exception as exc:  # noqa: BLE001 - an unreadable store is a 503, not a 500
        raise ApiDenied("state_unavailable", "The artefact records could not be read: %s" % exc, 503)


def _artefact(artefact_id: str) -> Dict[str, Any]:
    record = _artefact_book().get(artefact_id)
    if record is None:
        raise ApiDenied("artefact_not_found", "No artefact with that id.", 404,
                        {"reason": "artefact_not_found"})
    return record


def _artefact_for(call, artefact_id: str) -> Dict[str, Any]:
    """The artefact, if it is this caller's to read.

    A caller reads its own artefacts; the admin view reads every one. An
    artefact recorded before ownership existed belongs to no caller, so it is
    admin-only until it is claimed - the alternative is a record whose owner is
    unknown being readable by anyone holding its id, which is the whole defect.

    The refusal is a 404 and not a 403, for the reason runs already answer this
    way: whether another caller's artefact exists is that caller's information.
    """
    record = _artefact(artefact_id)
    if not history.belongs_to(record, _owner_of(call)):
        raise ApiDenied("artefact_not_found", "No artefact with that id.", 404,
                        {"reason": "artefact_not_found"})
    return record


def _session_failure(exc: "sessions.SessionError") -> "ApiDenied":
    """The API error for a session that could not be built or stored."""
    if exc.code in ("no_session_key", "bad_session_key", "sessions_unavailable"):
        return ApiDenied("session_unavailable", exc.message, 503, {"reason": exc.code})
    if exc.code in ("label_in_use", "label_unavailable"):
        return ApiDenied("invalid_request", exc.message, 409, {"reason": exc.code})
    return ApiDenied("invalid_request", exc.message, 400, {"reason": exc.code})


def _attach_session(call, body: Dict[str, Any], target: Optional[str],
                    tool: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Open the session this run names, or refuse the run.

    A session is only used where it belongs: the program and the host it was
    stored for, under a program whose rules allow it. What a tool that cannot
    take headers gets is a run marked as unable to use it, never a run that
    looks authenticated and was not.
    """
    label = str(body.get("session") or "").strip()
    if not label:
        return None
    store = _session_store()
    program = call.authorization.program if call.authorization else body.get("program")
    try:
        session = store.open(label, owner=_owner_of(call))
        verdict = sessions.check_use(
            session, program=program, host=target,
            policy=body.get("policy"),
            profile=program_profiles.get_profile(program) if program else None,
        )
    except sessions.SessionRefused as refused:
        raise ApiDenied("session_refused", refused.message, 403, refused.as_dict())
    call.fields["session_secrets"] = sessions.secrets_of(session)
    call.fields["session_material"] = session
    call.fields["session_verdict"] = verdict
    note, _env = _session_for_tool(call, tool)
    call.fields["session"] = sessions.run_note(verdict, used=note["used"],
                                               reason=note.get("reason"))
    return call.fields["session"]


def _session_for_tool(call, tool: Optional[Dict[str, Any]]) -> tuple:
    """Whether this tool took the session, and the environment that carries it.

    Per tool, not per run: a run can hold one tool that takes headers and one
    that cannot, and the result has to say which is which.
    """
    material = (call.fields or {}).get("session_material")
    if not material:
        return {"used": False}, None
    path = None
    if isinstance(tool, dict):
        try:
            path = registry().script_path(tool)
        except (RegistryError, KeyError, TypeError):
            path = None
    if sessions.tool_accepts(tool, path):
        return {"used": True}, sessions.header_env(material)
    return {"used": False, "reason": "tool_cannot_use_session"}, None


def _note_tools(call, per_tool: List[Dict[str, Any]]) -> None:
    """Put the per-tool session outcome on the run's session note."""
    note = (call.fields or {}).get("session")
    if not note:
        return
    note["tools"] = list(per_tool)
    used = [item for item in per_tool if item.get("used")]
    note["used"] = bool(used)
    if used:
        note.pop("reason", None)
    else:
        note["reason"] = "tool_cannot_use_session"
        names = ", ".join(str(item.get("id")) for item in per_tool) or "every tool"
        call.fields["session_note"] = (
            "%s does not declare that it can take session headers, so the run "
            "went without the session." % names
        )


def _session_secrets(call) -> List[str]:
    return list((call.fields or {}).get("session_secrets") or [])


def _session_keep(call) -> List[str]:
    """The session's label, program and host: readable, never redacted."""
    return sessions.keep_fields((call.fields or {}).get("session_material"))


def _session_env(call, tool: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    return _session_for_tool(call, tool)[1]


def _policy_for_run(call) -> Optional[Dict[str, Any]]:
    """The policy text this run was authorised against, where it was read, when.

    Kept on the run so a later validation rests on the policy the run stood on
    rather than on whatever a caller types at validation time, and so a reader
    sees the policy as it stood that day rather than as it stands now.
    """
    program = call.authorization.program if call.authorization else None
    if not program:
        return None
    text = _policy_from_engagement(program)
    source = "engagement"
    if not text:
        authorisation = getattr(call, "authorization", None)
        platform_source = str(getattr(authorisation, "source", "") or "")
        if platform_source in ("intigriti_api", "bugcrowd_api"):
            # A run another platform verified is not asked about on HackerOne: the
            # same handle on two platforms is two different programs, and a policy
            # read from the wrong one would have the run standing on a rule it
            # never saw. No policy is better than the other platform's.
            return None
        lookup = (call.fields or {}).get("scope_lookup") or _hackerone_lookup()
        text = _scope_policy(lookup, program)
        # Name the platform the text was read from: the authorisation record
        # already carries which one verified the scope.
        source = {
            "intigriti_api": "intigriti",
            "hackerone_api": "hackerone",
        }.get(platform_source, "hackerone")
    if not text:
        return None
    return {"text": text, "source": source, "read_at": _now_iso()}


def _record_history(call, target: str, route: str, findings: List[Dict[str, Any]],
                    tools: List[Dict[str, Any]], status: str = "ok",
                    route_checks: Optional[Dict[str, Any]] = None,
                    context: Optional[List[Dict[str, Any]]] = None,
                    skip_if_empty: bool = False,
                    duration_ms: Optional[int] = None,
                    duration_unknown_reason: Optional[str] = None,
                    started_at: Optional[str] = None,
                    finished_at: Optional[str] = None,
                    exit_code: Optional[int] = None,
                    termination: Optional[Dict[str, Any]] = None,
                    environment: Optional[Dict[str, Any]] = None,
                    artefact: Optional[Dict[str, Any]] = None,
                    manifest_sha256: Optional[str] = None,
                    job_id: Optional[str] = None,
                    identification: Optional[Dict[str, Any]] = None,
                    scope_rule: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """Keep this run so the target can be compared with it later.

    Returns the run's id when it was kept, so a caller can point at it later -
    a validation that writes its states back needs one. Recording never fails a
    run: the history is a convenience, and losing it must not lose the result
    the caller is waiting for.
    """
    # The attestation this run stood on learns that a run used it. Here, at the
    # top of the record, because a recon run is kept here and nowhere else: the
    # audit line is not written for it.
    _stamp_attestation_run(call)
    try:
        book = history_book()
        try:
            policy = _policy_for_run(call)
        except Exception:  # noqa: BLE001 - a policy read must not cost the run
            policy = None
        entry = book.record(
            policy=policy,
            # What this run knew about identifying itself, in the same shape the
            # response carries it: the state and the sentence. Kept on the run
            # because the record is what a later reader has, and a run that sent
            # no header because the policy named none has to be distinguishable
            # there from one where nobody checked.
            identification=identification,
            skip_if_empty=skip_if_empty,
            owner=_owner_of(call),
            session=(call.fields or {}).get("session"),
            program=(call.authorization.program if call.authorization else None),
            # The code of conduct's answers travel with the run that stood on them:
            # a recon run is kept in this history, not in the audit line, so a block
            # written only to the audit record would be lost for every scan.
            conduct={
                "intigriti": (call.fields or {}).get("intigriti_conduct"),
                "bugcrowd": (call.fields or {}).get("bugcrowd_conduct"),
            },
            target=target, route=route, findings=findings, tools=tools,
            at=_now_iso(), scope=_scope_asset(call), status=status,
            route_checks=route_checks, context=context,
            duration_ms=duration_ms,
            duration_unknown_reason=duration_unknown_reason,
            started_at=started_at, finished_at=finished_at,
            exit_code=exit_code, termination=termination,
            environment=environment, artefact=artefact,
            manifest_sha256=manifest_sha256, job_id=job_id, scope_rule=scope_rule,
        )
        run_id = (entry or {}).get("run_id")
        _note_first_result(call, tools, run_id)
        return run_id
    except (history.HistoryError, ApiDenied):
        return None


def _decorate_result(result: Dict[str, Any], subject: str) -> Dict[str, Any]:
    """Give a run one summary line, and its raw and error output as two blocks.

    The summary comes first because it is the answer; stdout and stderr are the
    evidence behind it and stay secondary.
    """
    found = result.get("findings") or []
    blocks: List[str] = []
    errors: List[str] = []
    step1 = result.get("step1_subdomains")
    items: List[Dict[str, Any]] = []
    if isinstance(step1, dict):
        items.append(step1)
    items.extend(result.get("step2_scans") or [])
    items.extend(result.get("results") or [])
    diagnostics: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        for entry in item.get("diagnostics") or []:
            if not isinstance(entry, dict):
                continue
            record = dict(entry, tool_id=item.get("tool_id"))
            # The same failure reported by several tools is one diagnostic, not
            # a count of tools that could not reach the same source - so the tool
            # is deliberately not part of the key. The check is, and a diagnostic
            # with no message is never folded into another with no message: two
            # absences are not the same failure, and merging them loses one.
            message = record.get("message")
            duplicate = False
            if message is not None:
                duplicate = any(
                    str(existing.get("check") or "") == str(record.get("check") or "")
                    and existing.get("message") == message
                    for existing in diagnostics)
            if not duplicate:
                diagnostics.append(record)
        label = "%s (%s)" % (item.get("tool_id") or "tool", item.get("status") or "")
        if item.get("stdout"):
            blocks.append("== %s ==\n%s" % (label, item["stdout"].rstrip()))
        if item.get("stderr"):
            errors.append("== %s ==\n%s" % (label, item["stderr"].rstrip()))
    if diagnostics:
        result["diagnostics"] = diagnostics
    result["summary"] = failures.summary_line(
        findings=found,
        subject=subject,
        state=result.get("state"),
        state_message=result.get("message"),
        diagnostics=diagnostics,
    )
    result["no_findings_line"] = failures.no_findings_line(
        findings=found,
        diagnostics=diagnostics,
        state=result.get("state"),
        subject=subject,
    )
    result["raw_output"] = "\n\n".join(blocks)
    result["error_output"] = "\n\n".join(errors)
    result["stdout_lines"] = failures.line_count(result["raw_output"])
    result["stderr_lines"] = failures.line_count(result["error_output"])
    result["stderr_errors"] = failures.error_count(result["error_output"])
    # The label says what the block holds: a section called "Error output" that
    # carries only progress lines misleads as badly as a false clean result.
    result["error_label"] = failures.output_label(result["error_output"])
    result["raw_label"] = "Raw output (%d lines)" % result["stdout_lines"]
    return result


def _collected_findings(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every finding a run produced, deduplicated and worst first."""
    found: List[Dict[str, Any]] = []
    step1 = (result.get("step1_subdomains") or {}).get("findings") or []
    found.extend(step1)
    for scan in result.get("step2_scans") or []:
        found.extend(scan.get("findings") or [])
    return findings_model.sort_findings(findings_model.dedupe(found))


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


@app.route("/refusals")
def refusals():
    """What we could not determine, with the record of each refusal.

    Outside the paywall on purpose: no key, no login, no account. The refusal is
    the advertisement; the audit record, team profiles and agent wiring are what
    is paid for. The coverage number comes from `engine/tally.py`, so the page
    answers for it instead of stating it.
    """
    return render_template(
        "refusals.html",
        cases=refusals_module.load(),
        coverage=refusals_module.coverage(),
        blob=refusals_module.blob_url,
    )


@app.route("/sample")
def sample_pack():
    """The sample pack, rendered from the pack file on this branch, on every request.

    Nothing is committed as HTML: a snapshot keeps the old words after the pack changes, and
    the page would then be a claim about the pack that is not the pack. A pack that cannot be
    read or does not name itself renders the "sample is unavailable" state, not an empty page.
    """
    page = sample_module.page(BASE_DIR)
    return render_template("sample.html", pack=page), (200 if page["available"] else 503)


@app.route("/workbench")
def operator_workbench():
    """The operator's own surface: every tool, the two scanners, and the programs.

    The door at `/` sells the pack and carries no console, so the tools need a
    route of their own. This one is not linked from the door: it is reached from
    /settings, and every call it makes still needs the key in the browser tab.
    Nothing here runs without that key, and nothing here is a product surface.
    """
    return render_template(
        "workbench.html",
        tools=registry().public_tools(),
        tool_count=len(registry().public_tools()),
    )


@app.route("/settings")
def operator_settings():
    """Where the operator's own keys go.

    Credentials only: no tool list, no target, no run control. The panel is the same
    renderSettings the tool page uses, so a key is handled in one place; this page only
    gives it a surface of its own, because a key field hidden inside a tool page is a key
    field nobody finds.
    """
    return render_template("settings.html")


_CLAIMS_DOC = {"loaded": False, "doc": None}


def claims_register():
    """data/interface_claims.json, read once: what is behind each number the pages show."""
    if not _CLAIMS_DOC["loaded"]:
        _CLAIMS_DOC["loaded"] = True
        try:
            with open(os.path.join(BASE_DIR, "data", "interface_claims.json"),
                      "r", encoding="utf-8") as handle:
                _CLAIMS_DOC["doc"] = json.load(handle)
        except (OSError, ValueError):
            _CLAIMS_DOC["doc"] = None
    return _CLAIMS_DOC["doc"]


def metrics_unproven(tool):
    """Whether this tool's radar is the recorded debt rather than a measurement.

    The label is driven by the register, not written into the template: when a
    vector gets a real provenance the group stops saying `none` and the label
    goes away on its own.
    """
    doc = claims_register()
    if not doc:
        return False
    vector = (tool or {}).get("metrics") or {}
    if not vector:
        return False
    for group in (doc.get("inventory") or {}).get("tool_metrics", {}).get("groups") or []:
        if group.get("vector") == vector:
            return group.get("state") == "none"
    return False


@app.route("/tool/<tool_id>")
def tool_detail(tool_id: str):
    tool = registry().get(tool_id)
    if not tool:
        abort(404)
    # The source is deliberately not read here: the page shows the review, not
    # the script. Tool code is not public on this deployment.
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
        review=review_content,
        tool_version=registry().version_of(tool),
        metrics_unproven=metrics_unproven(tool),
    )


@app.route("/download/<tool_id>")
@tool_route(engagements, keys, access, costly=False)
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
@tool_route(engagements, keys, access, costly=False)
def api_list_engagements():
    call = current_call()
    store = engagements()
    return call.respond(
        result={
            "engagements": [engagement.summary() for engagement in store.list()],
            "total": len(store.list()),
        }
    )


@app.route("/api/engagements/<program>", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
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
            {"reason": "program_not_registered"}, party=PROGRAM_SCOPE,
        )
    return call.respond(result={"engagement": engagement.as_record()})


# ---------------------------------------------------------------- tool API
@app.route("/api/skills")
@open_route()
def api_skills():
    """The reverse-engineering layer, as the app can serve it.

    A skill is a capability with a tool, a command and a proving test attached.
    The problems list is returned rather than swallowed: a layer that has drifted
    from its tools is visible here, not only in the suite.

    Two lists, because the deployment is not the repository. This app ships without
    `tests/`, so a skill's proving test cannot be read here - that is
    `unverifiable`, with the reason, and it is not a problem. A proving test that is
    missing from a tree that does carry the suite is a problem and stays one.
    """
    from engine import skills as skill_layer

    call = current_call()
    loaded = skill_layer.load_skills()
    return call.respond(result={
        "skills": skill_layer.summary(loaded),
        "total": len(loaded),
        "problems": skill_layer.validate(loaded),
        "unverifiable": skill_layer.unverifiable(loaded),
    })


@app.route("/api/run_tool/<tool_id>", methods=["POST"])
@tool_route(engagements, keys, access, costly=True)
def api_run_tool(tool_id: str):
    call = current_call()
    tool, aliased_from = registry().resolve(tool_id)
    if tool is None:
        raise ApiDenied("tool_not_found", "Tool not found.", 404, {"tool_id": tool_id})
    call.tool_id = tool.get("id")
    call.tool_version = registry().version_of(tool)

    body = _request_body()
    package: Optional[Dict[str, Any]] = None
    try:
        argv = runner.validate_argv(body.get("args", []))
    except runner.ArgError as exc:
        raise ApiDenied("invalid_request", str(exc), 400)

    targets = _targets_in(argv)
    declared = _declared_entry(body)
    strict = _scope_mode(body) == "program"
    from engine import program_rules

    tool_class = program_rules.tool_class(tool.get("id"))
    if strict:
        # Before anything else: a selected program with nothing to check is not
        # a scan that runs unchecked, it is a request that has to name a target.
        _refuse_unverifiable_arguments(argv, targets)
    if targets:
        program = _require_program(body, targets)
        lookup, source = _scope_lookup(body, program)
        lookup = _memo_lookup(lookup)
        call.fields["scope_lookup"] = lookup
        allow_attested = _allow_attested(body)
        for target in targets:
            call.authorize(
                program, target, declared, lookup, allow_attested, strict, tool_class,
                source=source,
            )

    # The scope says where a run may go; the program's own rule says whether it
    # allows the run at all. The panel applies both, so a run that skipped the
    # second was more permissive than the surface that offers it. The handle is
    # read first so a malformed one is still a bad request rather than a refusal.
    if targets:
        call.fields["policy_gate"] = _policy_gate_or_deny(
            body, program, lookup, allow_attested, tool_class)
    elif tool_class == program_rules.CLASS_OFFLINE:
        # A local file has no scope entry to match, so the scope check has nothing
        # to say about it - and this route used to start such a run without asking
        # anything at all. The program's own rule still applies: a file taken from
        # a program's application is work done on that program's behalf, and a run
        # that reached no host of theirs has still been run for them. So the file
        # names the program it is being read for, and passes the same gate a host
        # does, with the class the registry gives the tool.
        program = _require_program(body, targets)
        lookup, source = _scope_lookup(body, program)
        lookup = _memo_lookup(lookup)
        call.fields["scope_lookup"] = lookup
        call.fields["policy_gate"] = _policy_gate_or_deny(
            body, program, lookup, _allow_attested(body), tool_class)

    # This step's citation, taken before the run and kept with it: what the step
    # is, the sentence of the program's policy that governs it, and the verdict.
    # It is a gate here, not a label: `_step_or_deny` refuses the run when the step's
    # own reading refuses, so a mechanism whose job is to refuse is proven to refuse
    # rather than sitting in the tree with nobody calling it. For a tool run the
    # reading and the program gate read the same sentence, so the two agree today;
    # the point is that a step reading which ever refuses on its own stops the run
    # here instead of being recorded beside it.
    if targets or tool_class == program_rules.CLASS_OFFLINE:
        call.fields["step_policy"] = _record_step(_step_or_deny(
            forbid_only=True,
            body=body,
            program=program,
            scope=_program_scope(lookup, program),
            kind=step_policy.STEP_TOOL_RUN,
            tool=str(tool.get("id") or tool_id),
            target=targets[0] if targets else None,
            label=str(tool.get("name") or tool.get("id") or tool_id),
            allow_attested=_allow_attested(body),
            identification=(call.fields or {}).get("identification_block"),
            class_decision=None,
        ), owner=_owner_of(call))

    # What the tool produces against what the program accepts. A run whose whole
    # output is a class the program rejects is traffic that can report nothing,
    # and a list the filter cannot read is a question for a person, so both are
    # refused here rather than after the tool has reached the program's hosts.
    class_decision: Dict[str, Any] = {}
    if targets or tool_class == program_rules.CLASS_OFFLINE:
        class_decision = _class_filter_or_deny(
            program, str(tool.get("id") or tool_id), body)

    handle = _hackerone_handle(body)
    # The headers this program's rules require, from the source the caller
    # named. The pipeline path has always sent them; this route sent the
    # HackerOne handle alone, so the same program received an identified
    # pipeline run and an unidentified single-tool run.
    required_headers: Dict[str, str] = {}
    identification_note: Optional[str] = None
    identification: Optional[Dict[str, Any]] = None
    if targets:
        profile, _program_record = _program_profile(body, program)
        # The handle arrives with the request and the profile keeps the
        # placeholder, so the value is rendered here. A header the run cannot
        # form is a refusal, not a run that goes out unidentified: the program
        # asked to be able to tell this traffic from an attack.
        header_block = _identification_block(body, program, source, profile, handle)
        if header_block["problems"]:
            raise _identification_denied(header_block)
        required_headers = dict(header_block["headers"])
        identification_note = program_profiles.identification_note(header_block)
        # The state and the sentence together, in one shape, because the record
        # and the response have to answer the same question the same way: a run
        # that sent no header because the policy named none and a run where
        # nobody checked are different facts, and an empty header list says
        # neither of them.
        identification = {
            "state": header_block.get("state"),
            "note": identification_note,
        }
        call.fields["identification"] = dict(identification)
        # The identification answer travels to the step's panel as well: the same block the
        # run is sending, so the panel's third input is the header this run carries and not
        # a second reading of the same sentence.
        call.fields["identification_block"] = dict(header_block)
    _attach_session(call, body, targets[0] if targets else None, tool)
    _took, _env = _session_for_tool(call, tool)
    if (call.fields or {}).get("session"):
        _note_tools(call, [{"id": tool.get("id"), "used": bool(_took.get("used"))}])
    # The package is taken after the gates, so a run this program's rules refuse
    # does not spend an upload on a refusal, and before the run, so the file the
    # tool is given is the file whose hash the record will carry.
    if request.files:
        package = _receive_package()
        try:
            argv = runner.validate_argv(_with_package(argv, package))
        except runner.ArgError as exc:
            raise ApiDenied("invalid_request", str(exc), 400)
    # The hosts this run may reach. A run with no targets still passes the list,
    # empty: the guard then refuses every connection rather than reading an
    # absent list as no limit.
    # One intention, one scan. A caller who retries with the same key and the same
    # request gets the scan they already have; a caller who reuses the key for a
    # different request is told so by name rather than handed someone else's run.
    # The consult sits here, after every gate and after the package is read, because
    # the digest has to cover what the gates decided and which bytes were uploaded:
    # a key that matched on a request the program refuses would answer for a run
    # that never happened, and a key that ignored the file would answer one build's
    # report to a question about another.
    idem_key = _idempotency_key()
    idem = None
    if idem_key:
        digest = idempotency_model.digest_of(
            tool=str(tool.get("id") or tool_id),
            version=call.tool_version,
            argv=argv,
            targets=targets,
            program=body.get("program") if isinstance(body, dict) else None,
            scope_mode=_scope_mode(body),
            policy_sentence=_idempotent_sentence(call),
            package_sha256=(package or {}).get("sha256"),
        )
        book = idempotency_book()
        decision, record = book.begin(
            caller_id=call.caller_id, key=idem_key, digest=digest,
            tool=str(tool.get("id") or tool_id), scan_id=call.scan_id,
        )
        if decision == "replay":
            # Nothing ran, so nothing is spent: the day's scan goes back, and the
            # answer names the scan this request already has.
            _refund_scan(call)
            return call.respond(
                status=contract.STATUS_OK,
                result={
                    "idempotent_replay": True,
                    "scan_id": record.get("scan_id"),
                    "run_id": record.get("run_id"),
                    "state": book.state_of(record),
                    "status": record.get("status"),
                    "verdict": record.get("verdict"),
                    "recorded_at": record.get("updated_at"),
                    "note": (
                        "This key and this request already ran as %s. No second run "
                        "was started and no scan was spent." % (record.get("scan_id") or "")),
                },
                extra={"idempotent_replay": True},
            )
        if decision != "new":
            # conflict, in_progress or unknown. The decorator gives the scan back
            # because no tool started, so this refusal spends nothing either.
            raise _idempotent_denied(decision, record, idem_key, digest)
        idem = book
    # From here a tool starts: the scan this call spent is for a run, not for a
    # request that a gate in front of it refused.
    call.run_started = True
    if idem is not None:
        # The record moves to `running` where the tool actually starts. A record left
        # `accepted` says the request never reached a tool; one left `running` says a
        # process started the work and died. Both go stale into UNKNOWN, and the
        # difference is what tells a retry whether traffic may already have gone out.
        idem.start(caller_id=call.caller_id, key=idem_key)
    result = _run_one(tool, argv, handle, extra_env=_env,
                      program_headers=required_headers,
                      scope_hosts=_guard_scope(targets))
    # A run the guard refused before it let a single connection out sent nothing,
    # so it does not spend a scan of the day's allowance: the quota measures runs
    # that could reach a program's hosts, and the guard's own log is the evidence
    # of whether this one did.
    if _refused_before_sending(result):
        _refund_scan(call)
    payload = _tool_payload(
        tool, result, target=targets[0] if targets else (package or {}).get("filename"),
        asset=_scope_asset(call), scan_id=call.scan_id,
    )
    if package:
        # The hash travels with the result, because a static report about a file is
        # only about that file: the same package name from two builds is two
        # different inputs, and a finding a reader cannot tie to bytes is a claim.
        payload["package"] = dict(package)
        payload["evidence_source"] = (
            "the file itself: %d bytes read from %s, and no request sent"
            % (package["size"], package["sha256"]))
    _record(call, tool, targets[0] if targets else (package or {}).get("filename"),
            result.get("status", "ok"), 200,
            payload["verdict"], handle, program_headers=required_headers,
            identification=identification_note)
    if identification_note:
        # The reader of the result sees which identification state this run was
        # in, rather than inferring it from an empty header list. The run record
        # carries the same block, so the two cannot drift apart.
        payload["identification"] = dict(identification or {"note": identification_note})
    if class_decision:
        from engine import class_filter as _class_filter
        shown = _class_filter.present(class_decision)
        payload["class_filter"] = shown
        # The gate travels with the result, so a screen that composes a
        # submission from this payload reads the answer instead of the claim.
        payload["submission"] = _class_filter.submission_gate(
            shown, payload.get("findings") or [])
    # What the gate read and what it decided, beside the result it allowed: the
    # policy hash, when it was read, which reader read it, the reading itself and
    # the sentence it stands on. A run that says "allowed" without saying what it
    # read is an assertion; this is the record of a reading.
    if call.fields.get("policy_gate"):
        payload["program_policy"] = dict(call.fields["policy_gate"])
    if call.fields.get("step_policy"):
        # The step's own line, beside the run's: this is what a report cites for
        # this action, and it is on the result rather than only in a log.
        payload["step_policy"] = dict(call.fields["step_policy"])
    if call.fields.get("intigriti_conduct"):
        payload["intigriti_conduct"] = dict(call.fields["intigriti_conduct"])
    if call.fields.get("bugcrowd_conduct"):
        payload["bugcrowd_conduct"] = dict(call.fields["bugcrowd_conduct"])
    if call.fields.get("bugcrowd_runtime"):
        payload["bugcrowd_runtime"] = dict(call.fields["bugcrowd_runtime"])
    if call.fields.get("session"):
        payload["session"] = dict(call.fields["session"])
        if call.fields.get("session_note"):
            payload["session_note"] = call.fields["session_note"]
    # The gate runs inside the run, on the target this call was authorised for.
    # It sits before the redaction so anything the re-issue brings back is
    # redacted like the rest of the result.
    validated_findings, validation_summary = _validation_stage(
        call, body, payload.get("findings") or [], targets[0] if targets else None)
    payload["findings"] = validated_findings
    if class_decision:
        # The decision names the classes this program excludes; the findings are
        # what this run produced. Marking them here is the only place the two
        # meet on the run path, so a reader of the result sees which findings the
        # program's list does not admit without having to reach the submission
        # gate first. The mark travels with the finding into anything composed
        # from this payload.
        from engine import class_filter as _class_filter_marks
        payload["findings"] = _class_filter_marks.mark_findings(
            class_decision, payload["findings"])
    if validation_summary:
        payload["validation"] = validation_summary
    # Nothing the session carried may come back out in readable form; its own
    # label, program and host are not material and stay readable.
    payload = sessions.scrub_document(payload, _session_secrets(call), _session_keep(call))
    # The verdict travels on the envelope as well as inside the result, so a
    # program reading the response does not have to know where in the payload to
    # look for whether this run can be billed.
    _run_extra = {
        "hackerone_handle": handle,
        "verdict": (payload.get("verdict") or {}).get("verdict"),
        "billable": bool((payload.get("verdict") or {}).get("billable")),
        # What a price may attach to: this tool's verdict, not the request. The
        # line carries no price because this build chooses no price; it says
        # which of the three results this run produced.
        "billing": billing_model.order(
            [billing_model.line(tool.get("id"), payload.get("verdict"))],
            target=targets[0] if targets else None),
    }
    # A single tool run produces findings that have to be validated and has to
    # be visible in the target's history, so it keeps a run record like a smart
    # scan does. A run with no target and no findings says nothing about any
    # target: it is counted in the storage report rather than kept.
    payload["run_id"] = _record_history(
        call, targets[0] if targets else None, "run_tool",
        payload.get("findings") or [],
        [{"id": tool.get("id"), "version": call.tool_version,
          "status": payload.get("status"),
          # What the run was worth, so a kept run says which of its tools can be
          # billed without re-reading the payload.
          "verdict": (payload.get("verdict") or {}).get("verdict"),
          "verdict_reason": (payload.get("verdict") or {}).get("reason"),
          # What the record needs and the stub did not carry: the arguments that
          # decide whether the run stayed in scope, and the measured duration.
          "argv": argv,
          "duration_ms": payload.get("duration_ms"),
          "duration_unknown_reason": payload.get("duration_unknown_reason"),
          "exit_code": payload.get("exit_code"),
          "timed_out": payload.get("timed_out"),
          "started_at": payload.get("started_at"),
          "finished_at": payload.get("finished_at")}],
        status=str(payload.get("status") or "ok"),
        duration_ms=payload.get("duration_ms"),
        duration_unknown_reason=payload.get("duration_unknown_reason"),
        started_at=payload.get("started_at"),
        finished_at=payload.get("finished_at"),
        exit_code=payload.get("exit_code"),
        termination=({"exit_code": payload.get("exit_code"), "reason": "timed_out"}
                     if payload.get("timed_out")
                     else {"exit_code": payload.get("exit_code"),
                           "reason": None if payload.get("exit_code") is not None
                           else "no_exit_code"}),
        skip_if_empty=not package,
        identification=identification,
        context=(
            ([dict(_class_filter.present(class_decision), kind="class_filter")]
             if class_decision else [])
            + ([dict((call.fields or {}).get("policy_gate") or {}, kind="program_policy")]
               if (call.fields or {}).get("policy_gate") else [])
            + ([{"kind": "policy_step", "step": (call.fields or {}).get("step_policy")}]
               if (call.fields or {}).get("step_policy") else [])
            + ([{"kind": "package", "sha256": package["sha256"],
                 "size": package["size"], "filename": package["filename"]}]
               if package else [])
        ) or None,
        # A run whose input is a file names the file's hash in the record, so a
        # later reader can say which build the report is about.
        artefact=(dict(package, authenticity="hunter_upload", source="site upload")
                  if package else None),
    )
    if idem is not None:
        # The run is over and its record exists, so this key now answers with a scan
        # id and a state instead of a second run. A process that dies before this
        # line leaves the record accepted, which a reader reports as UNKNOWN rather
        # than inventing an ending for it.
        idem.finish(
            caller_id=call.caller_id, key=idem_key,
            state="done" if result.get("status") == "ok" else "failed",
            run_id=payload.get("run_id"),
            status=str(payload.get("status") or result.get("status") or ""),
            verdict=(payload.get("verdict") or {}).get("verdict"),
            http_status=_idempotent_http_status(result),
        )
    if aliased_from:
        payload["aliased_from"] = aliased_from
        payload["deprecated"] = True
    if result.get("status") == "timeout":
        diagnosis = payload.get("diagnosis") or {}
        return call.respond(
            status=contract.STATUS_TIMEOUT,
            result=payload,
            error=contract.error(
                "tool_timeout",
                diagnosis.get("message") or result.get("message") or "Tool timed out.",
                {
                    "timeout_seconds": runner.timeout_seconds(),
                    "category": diagnosis.get("category") or "timeout",
                    "hint": diagnosis.get("hint") or None,
                },
            ),
            http_status=504,
            extra=_run_extra,
        )
    if result.get("error_code") == "dependency_missing":
        return call.respond(
            status=contract.STATUS_ERROR,
            result=payload,
            error=contract.error(
                "dependency_missing",
                (payload.get("diagnosis") or {}).get("message")
                or result.get("message")
                or "A Python package is missing on the server.",
                {
                    "package": result.get("missing_dependency"),
                    "tool_id": tool.get("id"),
                    "category": "missing_dependency",
                    "hint": (payload.get("diagnosis") or {}).get("hint") or None,
                },
            ),
            http_status=500,
            extra=_run_extra,
        )
    if result.get("status") != "ok":
        # The message is the cause, not a shrug: the diagnosis names a missing
        # package, a timeout, a refusal or the tool's own last useful line.
        diagnosis = payload.get("diagnosis") or {}
        message = (
            diagnosis.get("message")
            or payload.get("summary")
            or result.get("message")
            or "The tool did not finish; open its error output for the last line it printed."
        )
        return call.respond(
            status=contract.STATUS_ERROR,
            result=payload,
            error=contract.error(
                result.get("error_code") or "tool_failed",
                message,
                {
                    "exit_code": result.get("exit_code"),
                    "category": diagnosis.get("category"),
                    "detail": diagnosis.get("detail") or None,
                    "hint": diagnosis.get("hint") or None,
                },
            ),
            http_status=502,
            extra=_run_extra,
        )
    return call.respond(result=payload, extra=_run_extra)


# --------------------------------------------------------------------------
# The suggestion panel
# --------------------------------------------------------------------------
def _suggestion_verdict(
    call: Any,
    program: str,
    argv: List[str],
    declared: Optional[str],
    lookup: Any,
    allow_attested: bool,
    strict: bool,
    tool_class: str,
    cache: Dict[Any, Dict[str, Any]],
    store_asset: Optional[Dict[str, Any]] = None,
    tool_id: Optional[str] = None,
    policy: Optional[Dict[str, Any]] = None,
    source: str = "",
) -> Dict[str, Any]:
    """What api_run_tool would do with this argv, without doing it.

    The checks run in the same order api_run_tool runs them: the argument
    validator, then the "a selected program needs a checkable target" refusal,
    then the program requirement, then the scope and rule gate itself. The rate
    limiter is deliberately not touched: a preview must not spend the budget the
    run needs, and the run still has to earn its own permission.

    Nothing here starts a tool, writes a run record, or sets call.authorization.
    """
    try:
        clean = runner.validate_argv(argv)
    except runner.ArgError as exc:
        return {"runnable": False, "reason": str(exc)}
    targets = _targets_in(clean)
    if strict and not targets:
        if store_asset:
            artefacts = {
                "android_manifest_audit": "an APK or AAB",
                "ios_app_plist_audit": "an IPA",
                "source_tree_audit": "a source tree",
            }
            # The target is the program's own store id and this tool reads a
            # file. Saying "name a target" would be wrong: the target is named,
            # it is just not a file this tool can open.
            return {
                "runnable": False,
                "reason": "'%s' is a store id, not a file. %s reads %s you supply at "
                "/tool/%s; nothing here downloads an app from a store."
                % (
                    store_asset.get("identifier") or "the target",
                    tool_id or "this tool",
                    artefacts.get(
                        tool_id or "",
                        "an APK or AAB"
                        if str(store_asset.get("type") or "").upper() == "GOOGLE_PLAY_APP_ID"
                        else "an IPA",
                    ),
                    tool_id or "",
                ),
            }
        return {
            "runnable": False,
            "reason": "A program is selected, so the run has to name a target that can be "
            "checked against that program's scope. None of this tool's arguments is one.",
        }
    if not program:
        if targets:
            return {
                "runnable": False,
                "reason": "No program is selected: the run gate requires the HackerOne "
                "program the target belongs to.",
            }
        return {"runnable": True}
    if not targets:
        # api_run_tool only consults the gate when an argument names a target, so
        # a local file with no network argument never reaches it. The exception
        # is the offline class: a file taken from a program's application is
        # work done for that program, and the route applies the class filter to
        # it - so the panel asks the same question here, or it would offer a row
        # the run refuses.
        if tool_class == program_rules.CLASS_OFFLINE and program and tool_id:
            from engine import class_filter

            decision = _class_filter_for(program, tool_id, {})
            if decision.get("decision") in (class_filter.FILTERED,
                                            class_filter.NEEDS_DECISION):
                return {"runnable": False,
                        "reason": decision.get("quote") or decision.get("reason"),
                        "question": ("what does this tool produce, and does this program "
                                     "accept it?"),
                        "class_filter": decision}
        return {"runnable": True}
    if call.engagements is None:
        return {"runnable": False, "reason": "Scope storage is unavailable on this deployment."}

    # No cache. The verdict is a function of the tool's declaration, the
    # program's profile and the filter's version with its mapping; a key of the
    # tool alone repeated the class-key bug one layer down, and a key of all
    # three inputs is a cache that never hits inside one request. The panel
    # computes a few hundred cheap decisions, so the cache was buying nothing
    # and could only ever hide a change.
    verdict: Dict[str, Any] = {"runnable": True}
    for target in targets:
        try:
            call.engagements.authorize(
                program,
                target,
                declared,
                call.key_label,
                hackerone=lookup,
                allow_attested=allow_attested,
                strict=strict,
                tool_class=tool_class,
                source=source,
            )
        except ScopeDenied as denied:
            verdict = {"runnable": False, "reason": denied.message}
            break
        except ScopeError as exc:
            verdict = {"runnable": False, "reason": str(exc)}
            break
    if verdict.get("runnable") and policy is not None:
        # A target in scope is half the gate. The other half is the program's own
        # rule about automated tools, and it is applied here so the panel cannot
        # offer a run the gate would refuse - including the case where the scope
        # came from a stored engagement and the policy could not be read at all.
        if policy.get("status") != "allowed":
            verdict = {
                "runnable": False,
                "reason": policy.get("message")
                or "This program's rule about automated tools could not be read, so no "
                   "tool is offered.",
            }
    if verdict.get("runnable") and tool_id:
        # The panel asks the third gate too: a tool whose whole output this
        # program rejects is not offered, because the run would refuse it.
        from engine import class_filter

        decision = _class_filter_for(program, tool_id, {})
        if decision.get("decision") in (class_filter.FILTERED, class_filter.NEEDS_DECISION):
            # The panel does not make the tool disappear: it says what is
            # outstanding, so the catalogue reads as decisions to be made rather
            # than as a product with a hole in it. The run route refuses; this
            # explains, in the same words.
            verdict = {
                "runnable": False,
                "reason": (
                    "no declared output classes; a decision is required before this can run"
                    if decision.get("decision") == class_filter.NEEDS_DECISION
                    and not decision.get("classes")
                    else (decision.get("quote") or decision.get("reason")
                          or "This program's out-of-scope list cannot clear this tool.")
                ),
                "question": "what does this tool produce, and does this program accept it?",
                "class_filter": decision,
            }
    return verdict


def _class_filter_for(program: Optional[str], tool_id: str,
                      body: Dict[str, Any]) -> Dict[str, Any]:
    """What this tool produces, against what this program will not accept.

    The third gate. The scope says where a run may go, the program's rule says
    whether it allows this class of tool, and this says whether what the tool
    produces could be reported against this program at all.
    """
    from engine import class_filter

    profile, _record = _program_profile(body or {}, program) if program else (None, None)
    return class_filter.decide(tool_id, (profile or {}).get("ineligible") if profile else None)


def _class_filter_or_deny(program: Optional[str], tool_id: str,
                          body: Dict[str, Any]) -> Dict[str, Any]:
    """Refuse a run whose whole output this program rejects, or cannot be read."""
    from engine import class_filter

    decision = _class_filter_for(program, tool_id, body)
    # The numbers travel with the sentence that makes them readable. "mapped 2 of
    # 49" reads as a dead filter unless the record says in place that the other
    # 47 are lines no library class corresponds to, and that a tool declaring one
    # of them gets needs_decision rather than a pass.
    coverage = dict(decision.get("coverage") or {})
    if coverage:
        if coverage.get("read") is False:
            coverage["explanation"] = (
                "no out-of-scope list was read for this program, so the filter has nothing "
                "to measure the tool against: 0 rows is an unread list, not a list that "
                "excludes nothing, and this run is not a clean result")
        else:
            coverage["explanation"] = (
                "%d of %d row(s) are mapped to a library class and %d are marked unmapped "
                "because no library class corresponds to the line; %d carry no class id at "
                "all. An unmapped row matches nothing on purpose, and any row without a "
                "class id turns a pass into needs_decision rather than clearing the tool."
                % (coverage.get("mapped", 0), coverage.get("rows", 0),
                   coverage.get("unmapped", 0), coverage.get("unindexed", 0))
            )
        decision = dict(decision, coverage=coverage)
    state = decision.get("decision")
    if state in (class_filter.FILTERED, class_filter.NEEDS_DECISION):
        if state == class_filter.FILTERED:
            message = (
                "every class %r produces is one this program rejects, so the run was not "
                "started: %s" % (tool_id, decision.get("quote") or decision.get("reason"))
            )
        else:
            message = (
                "this program's out-of-scope list cannot be read well enough to clear %r: %s"
                % (tool_id, decision.get("reason"))
            )
        raise ApiDenied(
            "scope_denied",
            message,
            403,
            {
                "reason": "class_%s" % state,
                "tool_id": tool_id,
                "quote": decision.get("quote"),
                "coverage": decision.get("coverage"),
            }, party=PROGRAM_SCOPE,
        )
    return decision


def _policy_gate_or_deny(
    body: Dict[str, Any],
    program: Optional[str],
    lookup: Any,
    allow_attested: bool,
    tool_class: str,
) -> Dict[str, Any]:
    """The program's rule about this class of tool, refused rather than assumed.

    One definition, because there are now two ways into it: a run that names a
    host, and a run that names a local file. A second copy is how the route and
    the panel drift apart, which is the defect this gate exists to prevent.
    """
    _hackerone_handle(body)
    # Intigriti asks a different question than HackerOne does, and it is asked
    # here so that every route which reaches this gate asks it once.
    conduct = _intigriti_conduct_or_deny(body, program)
    if conduct is not None:
        current_call().fields["intigriti_conduct"] = conduct
    # Bugcrowd's questions are asked here too, so every route that reaches this
    # gate asks them once: the review attestation for the report, and the stop
    # condition the run will carry.
    bugcrowd = _bugcrowd_conduct_or_deny(body, program)
    if bugcrowd is not None:
        current_call().fields["bugcrowd_conduct"] = bugcrowd
    scope_for_rules = None
    if lookup is not None:
        try:
            scope_for_rules = lookup(program)
        except Exception:  # noqa: BLE001 - an unreadable scope is not a permission
            scope_for_rules = None
    # The versions first, so the read this request builds - the one the card, the
    # gate and every step share - names the policy version it stands on.
    _policy_versions(body, program)
    policy_gate = _program_policy(scope_for_rules, allow_attested, program, tool_class)
    status = (policy_gate or {}).get("status")
    if status != "allowed" and not (status == "unknown" and allow_attested):
        raise ApiDenied(
            "scope_denied",
            (policy_gate or {}).get("message")
            or "This program's rule about automated tools could not be read, so the run "
               "is refused rather than assumed.",
            403,
            {
                "reason": "policy_%s" % (status or "unknown"),
                "decided_by": (policy_gate or {}).get("decided_by"),
                "profile": (policy_gate or {}).get("profile"),
                # The sentence that refused the run, quoted, so the refusal can
                # show what the program said instead of only that it said no.
                "verdict": "forbidden",
                "quote": (policy_gate or {}).get("sentence"),
                "policy": (policy_gate or {}).get("policy_read"),
            }, party=PROGRAM_SCOPE,
        )
    return policy_gate or {}


def _program_policy(scope: Any, allow_attested: bool = False,
                    handle: Optional[str] = None,
                    tool_class: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The program's own verdict on automated tools, in its own words.

    Read even when the scope came from a stored engagement rather than from
    HackerOne: the scope says where a run may go, this says whether this program
    allows the run at all. With no policy text and no profile the verdict is
    "unknown", which refuses rather than permits.
    """
    from engine import program_matrix, program_rules
    from engine import program_automation

    handle = handle or getattr(scope, "program", None)
    if scope is None and not handle:
        return None
    policy_text = getattr(scope, "policy", None) if scope is not None else None
    if scope is not None and not str(policy_text or "").strip():
        # A policy was fetched and came back empty. That is a read that produced
        # nothing, which is a known failure rather than a program with no rules,
        # so it refuses here instead of falling through to a recorded posture.
        return {
            "status": "unknown",
            "message": "This program's policy could not be checked: it was fetched and came "
            "back empty, so whether an automated tool is allowed cannot be read. Nothing is "
            "offered on a guess.",
            "sentence": None,
            "requirement": None,
            "decided_by": "rules",
            "profile": None,
            "profile_state": None,
            "posture_current": False,
            "attestation_note": None,
            "attested": False,
        }
    # With no live policy text, a stored engagement may still carry the posture
    # this program was read with, and a profile the same. What it may not do is
    # turn a silence into a permission: with neither, the verdict is unknown.
    profile = None
    if policy_text is None and handle:
        try:
            record = engagements().record(handle)
        except Exception:  # noqa: BLE001 - an unreadable store is not a permission
            record = None
        automation = (record or {}).get("automation")
        if isinstance(automation, dict) and automation.get("state"):
            # The record may say when the policy behind this posture was read, and
            # only a record of a read counts: the date has to sit in `policy_read`,
            # the object the read path writes, with the hash of the text it read. A
            # bare date on the record is not evidence of a read, and neither is the
            # record's own creation or write time: a date derived from either would
            # turn "this engagement was created recently" into "its policy was read
            # recently", which is the hole this refuses. No read recorded means the
            # posture is undated and the gate refuses it until the policy is read.
            read = (record or {}).get("policy_read")
            read_at = ""
            if isinstance(read, dict) and str(read.get("at") or "").strip() \
                    and str(read.get("sha256") or "").strip():
                read_at = str(read["at"]).strip()
            profile = {"handle": handle, "automation": automation}
            if read_at:
                profile["source"] = {"fetched_at": read_at,
                                     "retrieved_via": "stored engagement"}
    # A source that publishes its rules as fields (Intigriti) puts the profile
    # on the scope. It decides before the keyword rules do, so a structured rule
    # - a zero rate, a header that cannot be formed - is not overruled by prose.
    scope_profile = getattr(scope, "profile", None) if scope is not None else None
    # One parse for the gate, the card and every step of this request. Asking the
    # rules and then asking the card was two readings of one text, which is how a
    # step ends up citing a sentence the gate never read.
    reader = _policy_read_for(scope, handle, allow_attested=allow_attested,
                              profile=scope_profile or profile)
    verdict = reader.verdict(tool_class or program_rules.CLASS_AUTOMATED)
    sentence = None
    if verdict.get("matches"):
        sentence = verdict["matches"][0].get("sentence")
    # A policy can allow the run and still close what it produces unvalidated,
    # and the panel says so instead of "nothing forbids it".
    requirement = reader.requirement()
    source = (scope_profile or profile) if isinstance(scope_profile or profile, dict) else {}
    return {
        "status": verdict.get("status"),
        "message": verdict.get("message"),
        "sentence": sentence,
        "requirement": requirement,
        # What the gate read, so the record can be audited instead of trusted: the
        # hash of the exact text, when it was read, and which reader read it.
        "read": {
            "policy_sha256": program_automation.policy_hash(policy_text),
            "read_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "reader": program_matrix.READER_VERSION,
            "policy_chars": len(policy_text or ""),
            "source": (source.get("source") or {}).get("url"),
            "fetched_at": (source.get("source") or {}).get("fetched_at"),
        },
        # The guard's own answer, which is what decides whether silence was read
        # as silence: value, the sentence it stands on, and why.
        "automation_reading": verdict.get("automation_reading"),
        "decided_by": verdict.get("decided_by") or "rules",
        "profile": verdict.get("profile"),
        "profile_state": verdict.get("profile_state"),
        # A posture that is the last one read, and whether this request stands on
        # it by attesting rather than by a current reading of the policy.
        "posture_current": verdict.get("posture_current", True),
        "attestation_note": verdict.get("attestation_note"),
        "attested": bool(verdict.get("attested")),
        # The parse this verdict came from, named so a step's citation and the
        # gate's answer can be compared instead of trusted to agree.
        "policy_read": reader.snapshot(),
    }


# -- one policy read per program, cited on every step -------------------------

_STANDALONE_READS: Dict[str, Any] = {}


def _policy_reads() -> Dict[str, Any]:
    """The policy reads this request has made, so one program is parsed once.

    The pre-scan card, the run gate, the submission gate and every step of one
    request stand on the same parse, because four parses of one text are four
    chances to disagree about it. The key carries the program and the hash of the
    text that was read: a second program is a second read, and a policy that
    changed is a different one.
    """
    if not has_app_context():
        # Called outside a request - a script, or a test of the gate itself. There
        # is no request to share the parse with, so the process answers instead:
        # still one parse of one text, not a second reading of the same policy.
        return _STANDALONE_READS
    reads = getattr(g, "_arsenal_policy_reads", None)
    if reads is None:
        reads = {}
        g._arsenal_policy_reads = reads
    return reads


def _known_versions(program: Optional[str]) -> List[Dict[str, Any]]:
    """The policy versions this request has already read for a program."""
    if not has_app_context():
        return []
    known = getattr(g, "_arsenal_policy_versions", None) or {}
    return list(known.get(str(program or "")) or [])


def _policy_read_for(scope: Any, program: Optional[str], *,
                     allow_attested: bool = False,
                     versions: Optional[List[Dict[str, Any]]] = None,
                     profile: Optional[Dict[str, Any]] = None
                     ) -> "policy_read.PolicyRead":
    """This request's read of one program's policy, from the text already fetched."""
    from engine import program_automation

    handle = program or (getattr(scope, "program", None) if scope is not None else None)
    text = getattr(scope, "policy", None) if scope is not None else None
    if versions is None:
        versions = _known_versions(handle)
    # The platform's own version is part of the key, not only the hash of the text: a
    # policy can be republished with the same bytes and a new created_at, and that is a
    # reading that has to be taken again rather than served from the parse before it.
    newest = {}
    for entry in versions or ():
        if isinstance(entry, dict) and (entry.get("id") or entry.get("created_at")):
            newest = entry
            break
    key = "%s|%s|%s|%s|%s|%s" % (
        handle or "",
        program_automation.policy_hash(text) if text else "-",
        "attested" if allow_attested else "read",
        "profile" if profile is not None else "-",
        str(newest.get("id") or "-"),
        str(newest.get("created_at") or "-"),
    )
    reads = _policy_reads()
    if key not in reads:
        if profile is not None:
            # A stored engagement carries the posture the program was read with. It
            # is the profile this read stands on when there is no live text.
            reads[key] = policy_read.PolicyRead(
                program=handle,
                text=text,
                instructions=getattr(scope, "instructions", None) if scope is not None else None,
                profile=profile,
                allow_attested=allow_attested,
                versions=versions,
                source=str(getattr(scope, "policy_source", "") or "") or None,
            )
        else:
            reads[key] = policy_read.from_scope(
                scope, handle, allow_attested=allow_attested, versions=versions,
                source=str(getattr(scope, "policy_source", "") or "") or None,
            )
    return reads[key]


def _policy_versions(body: Dict[str, Any], program: Optional[str]) -> List[Dict[str, Any]]:
    """HackerOne's own list of this program's policy revisions, newest first.

    A step's verdict is recomputed when the policy moves, and this is the formal
    way to know it moved: the platform's version of the document, not a hash this
    app invented. A deployment that cannot read the list - no credentials, another
    platform, an older API - gets an empty list, and the hash of the text answers
    the same question: it changes exactly when the bytes do, so a changed policy
    is never served from a reading taken before the change.
    """
    if not program:
        return []
    try:
        if _resolve_source(body) != "hackerone":
            return []
    except Exception:  # noqa: BLE001 - an unreadable source is answered by the hash
        return []
    try:
        username, token = _require_hackerone_credentials()
    except ApiDenied:
        return []
    from engine import hackerone_api

    try:
        versions = hackerone_api.fetch_policy_versions(program, username, token)
    except Exception:  # noqa: BLE001 - no version list is a hash, not a failure
        return []
    if not has_app_context():
        return []
    known = getattr(g, "_arsenal_policy_versions", None)
    if known is None:
        known = {}
        g._arsenal_policy_versions = known
    known[str(program)] = list(versions or [])
    return versions


def _panel_for_step(*, reader: Any, call: Any, program: Optional[str],
                    step: Dict[str, Any], tool: Optional[str],
                    identification: Optional[Dict[str, Any]] = None,
                    class_decision: Optional[Dict[str, Any]] = None
                    ) -> Dict[str, Any]:
    """The six inputs this step stands on, each with value, source and state.

    A number is not allowed to be wider than its evidence, so nothing here is shown
    as live unless it was established for this step, in this request. A value that
    came from an earlier read is `cached` with the time of that read; a value nobody
    established is `unknown` with the reason; an input this step does not read is
    `not_applicable` and says so instead of showing a placeholder.
    """
    from engine import step_state

    card = reader.card()
    snapshot = reader.snapshot()
    profile = reader.profile or {}
    profile_source = (profile.get("source") or {}) if isinstance(profile, dict) else {}
    profile_at = profile_source.get("fetched_at")
    version = snapshot.get("policy_version") or {}
    version_value = {
        "id": version.get("id"),
        "created_at": version.get("created_at"),
        "sha256": version.get("sha256"),
        "kind": version.get("kind"),
    }
    inputs: Dict[str, Any] = {}

    # 1. the program's policy: which version, when it was created, and whether the
    #    reading this step stands on was taken now or comes from an earlier read.
    if card.get("status") == "ok":
        inputs["policy"] = step_state.live(
            dict(version_value, chars=snapshot.get("chars")),
            snapshot.get("source") or "the program record read for this request",
            at=snapshot.get("read_at"))
    elif card.get("status") == "profile_only":
        inputs["policy"] = step_state.cached(
            version_value, "the profile this program's policy was read into",
            profile_at or snapshot.get("read_at") or "unknown",
            note=card.get("message"))
    else:
        inputs["policy"] = step_state.unknown(
            card.get("message") or "the policy could not be read")

    # 2. scope: was this target checked against this program, for this request.
    auth = getattr(call, "authorization", None) if call is not None else None
    target = step.get("target")
    if auth is None:
        if target:
            inputs["scope"] = step_state.unknown("no scope check ran for this step")
        else:
            inputs["scope"] = step_state.not_applicable(
                "this step names no target to check against the program's scope")
    else:
        inputs["scope"] = step_state.live(
            {
                "verification": getattr(auth, "verification", None),
                "verified": getattr(auth, "verification", None) == "verified",
                "scope_entry": getattr(auth, "scope_entry", None),
                "verified_against": getattr(auth, "verified_against", None),
                "scope_mode": getattr(auth, "scope_mode", None),
                "stored_at": getattr(auth, "scope_stored_at", None),
            },
            getattr(auth, "source", None) or "the stored scope for this program",
            at=contract.isoformat(contract.utc_now()))

    # 3. identification: the header the program asked for, in the words the read
    #    produced. policy_named_none and policy_read_unanswered are answers, not
    #    blanks, and only the answered ones are live.
    if isinstance(identification, dict) and identification.get("state"):
        state = str(identification.get("state"))
        if state in ("policy_read_unanswered", "policy_not_read", "policy_read_failed"):
            problems = identification.get("problems") or []
            inputs["identification"] = step_state.unknown(
                "; ".join(str(item) for item in problems)
                or "the program's identification requirement was not answered for this step")
        else:
            inputs["identification"] = step_state.live(
                {
                    "state": state,
                    "headers": sorted((identification.get("headers") or {}).keys()),
                    "quotes": identification.get("quotes") or [],
                },
                "the identification block this step computed",
                at=contract.isoformat(contract.utc_now()))
    elif target:
        inputs["identification"] = step_state.unknown(
            "this route did not read the program's identification requirement for this step")
    else:
        inputs["identification"] = step_state.not_applicable(
            "this step reaches no host of the program's")

    # 4. limits: rate, daily quota and concurrency, each with its own state.
    numbers = dict(getattr(call, "numbers", None) or {}) if call is not None else {}
    quota = dict(getattr(call, "quota_status", None) or {}) if call is not None else {}
    if not numbers:
        inputs["limits"] = step_state.unknown("this route did not resolve the caller's limits")
    else:
        parts: Dict[str, Any] = {
            "rate_limit_per_minute": {"value": numbers.get("rate_limit_per_minute"),
                                      "state": "live"},
            "daily_quota": {"value": numbers.get("daily_quota"), "state": "live"},
            "max_concurrency": {"value": numbers.get("max_concurrency"), "state": "live"},
            "slot_held": {"value": bool(getattr(call, "slot_held", False)), "state": "live"},
        }
        if quota:
            parts["quota_remaining"] = {"value": quota.get("remaining"), "state": "live",
                                        "resets_at": quota.get("resets_at")}
            inputs["limits"] = step_state.live(
                parts, "the caller's plan and the quota ledger", at=quota.get("resets_at"))
        else:
            parts["quota_remaining"] = {
                "value": None, "state": "unknown",
                "reason": "the daily counter was not read for this route",
            }
            inputs["limits"] = step_state.entry(
                parts, source="the caller's plan", state=step_state.UNKNOWN,
                reason="the daily counter was not read for this route")

    # 5. class: is this step's class of work mapped, and is it excluded here.
    from engine import program_rules

    rules = program_rules.load_rules()
    mapped_classes = rules.get("tool_classes") or {}
    klass = program_rules.tool_class(tool) if tool else program_rules.CLASS_AUTOMATED
    excluded: Any = None
    excluded_state = "unknown"
    excluded_reason = "this program's excluded classes were not read for this step"
    if isinstance(class_decision, dict):
        excluded_classes = [str(name).lower() for name in
                            (class_decision.get("program_excluded_classes") or [])]
        if excluded_classes:
            excluded = klass.lower() in excluded_classes
            excluded_state = "live"
            excluded_reason = None
    inputs["class"] = step_state.entry(
        {
            "tool_class": klass,
            "mapped": bool(tool and str(tool) in mapped_classes),
            "excluded_for_program": {"value": excluded, "state": excluded_state,
                                     "reason": excluded_reason},
        },
        source="config/program_rules.json and this program's excluded classes",
        state=step_state.LIVE if tool else step_state.UNKNOWN,
        reason=None if tool else "this step names no tool, so no class is mapped for it")

    # 6. automation: the reading itself, with the sentence it stands on.
    reading = reader.reading(klass)
    if card.get("status") == "ok":
        inputs["automation"] = step_state.live(
            {"value": reading.get("value"), "quote": reading.get("quote")},
            "the policy read for this request", at=snapshot.get("read_at"))
    elif card.get("status") == "profile_only":
        inputs["automation"] = step_state.cached(
            {"value": reading.get("value"), "quote": reading.get("quote")},
            "the profile this program's policy was read into",
            profile_at or snapshot.get("read_at") or "unknown")
    else:
        inputs["automation"] = step_state.unknown(
            card.get("message") or "the policy could not be read")
    return inputs


def _step_id(kind: str, tool: Optional[str], label: Optional[str],
             target: Optional[str]) -> str:
    """A step's stable id, so an approval names one step and not a kind of step."""
    return "%s:%s" % (kind, tool or label or target or "-")


def _approval_moment(stored: Dict[str, Any]) -> datetime.datetime:
    """When the person gave this approval, or a refusal naming what is wrong with it.

    The stored record carries the time as text, and the approval is re-applied at that
    time rather than at the time of this read, so the two paths agree about when the
    person decided. A time that cannot be read, or that carries no timezone, is a
    refusal and not a fallback: assuming UTC would invent a fact about when somebody
    said yes, and an approval at an invented moment is an approval nobody can check.
    """
    raw = stored.get("at")
    if not isinstance(raw, str) or not raw.strip():
        raise ApiDenied(
            "approval_time_unreadable",
            "The approval recorded for this step carries no time, so it cannot be "
            "re-applied. Record the approval again.",
            409,
            {"reason": "approval_time_missing", "stored_at": raw},
        )
    try:
        moment = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise ApiDenied(
            "approval_time_unreadable",
            "The approval recorded for this step carries a time that cannot be read "
            "(%r), so it cannot be re-applied. Record the approval again." % (raw,),
            409,
            {"reason": "approval_time_unparseable", "stored_at": raw},
        )
    if moment.tzinfo is None:
        raise ApiDenied(
            "approval_time_unreadable",
            "The approval recorded for this step carries a time with no timezone "
            "(%r), so when it was given cannot be known. Record the approval again."
            % (raw,),
            409,
            {"reason": "approval_time_naive", "stored_at": raw},
        )
    return moment


def _step_reading(*, body: Dict[str, Any], program: Optional[str], scope: Any,
                  kind: str, tool: Optional[str] = None, target: Optional[str] = None,
                  label: Optional[str] = None, phase: Optional[str] = None,
                  question: Optional[str] = None,
                  allow_attested: bool = False,
                  call: Any = None,
                  identification: Optional[Dict[str, Any]] = None,
                  class_decision: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The citation for one step, from this request's read of the program's policy.

    The step is normalised here so every door describes its step the same way, and
    the reading carries the program it was read for: a step on one program never
    inherits another program's verdict.
    """
    _policy_versions(body, program)
    # One caller for the whole reading: the approval lookup below asks who is asking,
    # and a route that forgets to pass `call` must not turn that into "nobody", which
    # would make every approval look like it was never given.
    call = call or current_call()
    reader = _policy_read_for(scope, program, allow_attested=allow_attested)
    try:
        one = step_policy.step(kind=kind, id=_step_id(kind, tool, label, target),
                               label=label, tool=tool,
                               target=target, question=question, program=program,
                               phase=phase)
    except step_policy.StepError as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_step"})
    reading = reader.step(one, inputs=_panel_for_step(
        reader=reader, call=call or current_call(), program=program, step=one, tool=tool,
        identification=identification, class_decision=class_decision))
    verdict = reader.verdict()
    # What the app's own gate read, beside what the step read: a step whose policy
    # is silent can still have been allowed by this program's profile, and a reader
    # is entitled to see which of the two answered.
    reading["gate"] = {
        "status": verdict.get("status"),
        "decided_by": verdict.get("decided_by"),
        "posture_current": verdict.get("posture_current", True),
        "attestation_note": verdict.get("attestation_note"),
    }
    # A sentence that is a list item is read with its lead-in, and the panel says which
    # lead-in it found or that it could not resolve one: an item under "not eligible" is a
    # rule about reports, and an item with no readable list is a question, not a stance.
    automation_reading = verdict.get("automation_reading") or {}
    if automation_reading.get("list_rule"):
        reading["list_rule"] = automation_reading["list_rule"]
    if automation_reading.get("list_unresolved"):
        reading["list_unresolved"] = automation_reading["list_unresolved"]
    if reading.get("verdict") == step_policy.VERDICT_NOT_STATED:
        # Silence is the person's to settle, and only with an approval recorded for
        # this step at this policy version. A body field cannot supply one: the
        # approval is looked up, never read from the request.
        stored = step_log.find_approval(
            program, one, (reading.get("policy") or {}).get("policy_version"),
            approver=getattr(call, "key_label", None))
        if stored:
            reading = step_policy.approve(
                reading, approver=stored.get("made_by") or "user",
                at=_approval_moment(stored), note=stored.get("note"))
    return reading


def _record_step(reading: Dict[str, Any], owner: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Keep one step in the ledger, and return the entry the record carries.

    The owner travels with the row: a step names a program, a target and a time,
    which is the shape of one caller's work, and a list of them is that caller's.
    """
    entry = step_policy.ledger_entry(reading)
    try:
        step_log.append(entry, owner=owner)
    except step_log.StepLogError:
        # A ledger that cannot be written must not lose the run, and it must not
        # pretend the step was recorded either.
        entry = dict(entry, ledger="unwritten")
    return entry


def _step_refusal(reading: Dict[str, Any], allowed: Dict[str, Any]) -> ApiDenied:
    """A refusal that names the sentence that refused it."""
    policy = reading.get("policy") or {}
    return ApiDenied(
        "policy_step_refused",
        allowed.get("reason") or "This step is refused by the program's policy.",
        403,
        {
            "reason": "policy_%s" % (reading.get("verdict") or "unknown"),
            "verdict": reading.get("verdict"),
            "quote": reading.get("quote"),
            "section": reading.get("section"),
            "step": reading.get("step"),
            "program": reading.get("program"),
            "needs_decision": bool(allowed.get("needs_decision")),
            "policy": {
                "policy_sha256": policy.get("policy_sha256"),
                "policy_version": policy.get("policy_version"),
                "read_at": policy.get("read_at"),
                "source": policy.get("source"),
            },
        },
        # The same party the program gate's refusal names: a step the program's policy
        # refuses owes the program nothing, and the refusal says so the same way.
        party=PROGRAM_SCOPE,
    )


def _step_or_deny(*, forbid_only: bool = False, **kwargs: Any) -> Dict[str, Any]:
    """The reading, or a refusal that quotes the sentence that refused it.

    `forbid_only` is what a run route asks for: a stated prohibition from the step's own
    reading stops the run, while a step the policy does not settle is left to the program
    gate and the approval control that already answer it. That is deliberate rather than
    tidy - enforcing silence here as well would refuse runs the program gate allows under
    an attestation, which is a behaviour change this fix does not make on its own.
    """
    reading = _step_reading(**kwargs)
    allowed = step_policy.may_run(reading)
    if not allowed.get("run"):
        if forbid_only and reading.get("verdict") != step_policy.VERDICT_FORBIDDEN:
            return reading
        raise _step_refusal(reading, allowed)
    return reading


def _workflow_steps(body: Dict[str, Any], program: Optional[str], scope: Any,
                    report: Dict[str, Any], *, allow_attested: bool = False,
                    first: Optional[Dict[str, Any]] = None,
                    kind: str = step_policy.STEP_RECON_PHASE) -> List[Dict[str, Any]]:
    """One citation per phase of a recon chain, recorded as the phases happened.

    The chain is several steps, not one: the enumeration asks sources about the
    target's name, and each host it found alive is then scanned separately. A
    single reading for the whole workflow is the granularity that failed, so each
    phase gets its own line - the phase, the host it went to, the sentence.
    """
    entries: List[Dict[str, Any]] = []
    if isinstance(first, dict):
        entries.append(first)
    phases: List[tuple] = []
    for row in report.get("step2_scans") or ():
        if not isinstance(row, dict):
            continue
        host = str(row.get("host") or row.get("target") or "").strip()
        if not host:
            continue
        phases.append(("recon:scan:%s" % host, "Auto Recon: scan of %s" % host, host))
    for step_id, label, host in phases:
        tool = None
        for row in report.get("step2_scans") or ():
            if isinstance(row, dict) and str(row.get("host") or "") == host:
                tool = str(row.get("tool_id") or "") or None
                break
        reading = _step_reading(body=body, program=program, scope=scope, kind=kind,
                                tool=tool, target=host, label=label,
                                allow_attested=allow_attested)
        entry = _record_step(reading, owner=_owner_of(call))
        entry["step_id"] = step_id
        entries.append(entry)
    return entries


@app.route("/api/step/reading", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_step_reading():
    """The citation for a step before it runs: the step, the sentence, the verdict.

    No tool runs here and no request goes to a program's hosts: this is the read
    that lets a screen show the sentence before the step, which is the whole point
    of a per-step citation. A forbidden step comes back with the sentence that
    refused it and `may_run.run` false; a `not_stated` one comes back asking for
    the user's decision.
    """
    call = current_call()
    body = _json_body()
    raw = body.get("step") if isinstance(body.get("step"), dict) else {}
    target = str(raw.get("target") or "").strip() or None
    program = _require_program(body, [target] if target else [])
    kind = str(raw.get("kind") or step_policy.STEP_TOOL_RUN)
    try:
        one = step_policy.step(kind=kind, id=None, label=raw.get("label"),
                               tool=raw.get("tool"), target=target,
                               question=raw.get("question"), program=program,
                               phase=raw.get("phase"), report=raw.get("report"))
    except step_policy.StepError as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_step"})
    lookup, source = _scope_lookup(body, program)
    lookup = _memo_lookup(lookup)
    # No scope check here, on purpose: the store's authorisation applies the program's
    # rule before anything else, so it refuses a program that forbids automation -
    # exactly the program whose step has to be able to say why. These routes send
    # nothing, so there is nothing to authorise: the panel says the scope was not
    # checked for this step, and the door that starts the step checks it.
    scope = _program_scope(lookup, program)
    reading = _step_reading(
        body=body, program=program, scope=scope, kind=one["kind"], tool=one["tool"],
        target=one["target"], label=one["label"], phase=one["phase"],
        question=one["question"], allow_attested=_allow_attested(body))
    return call.respond(result={
        "reading": reading,
        "may_run": step_policy.may_run(reading),
    })


@app.route("/api/step/record", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_step_record():
    """Record a step the user took by hand, with the citation it carried.

    The reading is computed here, from the policy this deployment reads, and never
    taken from the caller: a record whose quote came from the thing being recorded
    is not a record. A step the policy does not settle needs the user's decision,
    and without one this answers with the reading and asks for it.
    """
    call = current_call()
    body = _json_body()
    raw = body.get("step") if isinstance(body.get("step"), dict) else {}
    target = str(raw.get("target") or "").strip() or None
    program = _require_program(body, [target] if target else [])
    kind = str(raw.get("kind") or step_policy.STEP_MANUAL)
    try:
        one = step_policy.step(kind=kind, id=None, label=raw.get("label"),
                               tool=raw.get("tool"), target=target,
                               question=raw.get("question"), program=program,
                               phase=raw.get("phase"), report=raw.get("report"))
    except step_policy.StepError as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_step"})
    lookup, _source = _scope_lookup(body, program)
    scope = _program_scope(_memo_lookup(lookup), program)
    reading = _step_reading(
        body=body, program=program, scope=scope, kind=one["kind"], tool=one["tool"],
        target=one["target"], label=one["label"], phase=one["phase"],
        question=one["question"], allow_attested=_allow_attested(body))
    allowed = step_policy.may_run(reading)
    if not allowed.get("run"):
        raise _step_refusal(reading, allowed)
    entry = _record_step(reading, owner=_owner_of(call))
    return call.respond(result={"entry": entry, "reading": reading})


@app.route("/api/step/approve", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_step_approve():
    """The person's approval of one step the policy does not settle.

    This is the control behind the button: it exists only for a `not_stated` step,
    it records who approved, when, which program, which step and the policy version
    read at that moment, and it grants nothing beyond that step at that version. A
    forbidden step is refused here - a stated prohibition is not approvable - and a
    permitted one needs no approval, so it is refused too rather than recorded as if
    it had needed one.
    """
    call = current_call()
    body = _json_body()
    raw = body.get("step") if isinstance(body.get("step"), dict) else {}
    target = str(raw.get("target") or "").strip() or None
    program = _require_program(body, [target] if target else [])
    kind = str(raw.get("kind") or step_policy.STEP_TOOL_RUN)
    lookup, source = _scope_lookup(body, program)
    lookup = _memo_lookup(lookup)
    # No scope check here, on purpose: the store's authorisation applies the program's
    # rule before anything else, so it refuses a program that forbids automation -
    # exactly the program whose step has to be able to say why. These routes send
    # nothing, so there is nothing to authorise: the panel says the scope was not
    # checked for this step, and the door that starts the step checks it.
    scope = _program_scope(lookup, program)
    reading = _step_reading(
        body=body, program=program, scope=scope, kind=kind, tool=raw.get("tool"),
        target=target, label=raw.get("label"), phase=raw.get("phase"),
        question=raw.get("question"), allow_attested=False, call=call)
    try:
        approved = step_policy.approve(
            reading, approver="user",
            note=str(body.get("note") or "").strip() or None)
    except step_policy.StepError as exc:
        raise ApiDenied("not_approvable", str(exc), 409,
                        {"reason": "not_approvable", "verdict": reading.get("verdict")})
    approved["decision"]["approver_key"] = getattr(call, "key_label", None)
    approved["decision"]["approver_account"] = getattr(call, "account_id", None)
    try:
        step_log.record_approval(approved["decision"])
    except step_log.StepLogError as exc:
        raise ApiDenied("approval_not_stored", str(exc), 503,
                        {"reason": "approval_not_stored"})
    entry = _record_step(approved, owner=_owner_of(call))
    return call.respond(result={"reading": approved, "entry": entry,
                                "may_run": step_policy.may_run(approved)})


@app.route("/api/steps/doors", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_steps_doors():
    """Every path that starts a step, and whether a gate is on it.

    The panel shows this beside the step it is about to start, so the reader can see
    that the step in front of them is one of a counted set rather than the only path
    into the engine. The count is this app's own enumeration of its own source, and
    it says which paths it did not verify: a number is not wider than what was counted.
    """
    call = current_call()
    from engine import step_doors

    doors = step_doors.enumeration(BASE_DIR)
    network = step_doors.classification(BASE_DIR)
    return call.respond(result={
        "doors": doors,
        "network": {
            "count": network["count"],
            "below_a_gated_door": network["below_a_gated_door"],
            "platform_traffic": network["platform_traffic"],
            "not_reachable": network["not_reachable"],
            "untraced": network["untraced"],
        },
    })


@app.route("/api/steps", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_steps():
    """Every step recorded, with the policy sentence it carried."""
    call = current_call()
    program = (request.args.get("program") or "").strip() or None
    limit = request.args.get("limit")
    try:
        limit_value = max(1, min(int(limit or 200), 400))
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "limit must be a whole number.", 400)
    rows = step_log.entries(program=program, limit=limit_value, owner=_owner_of(call))
    # The formal drift signal, beside the verdicts it applies to: a stored row was
    # computed against one policy version, and this is the version the platform names
    # now. A row whose version moved is marked stale rather than shown as current,
    # because a verdict is only true for the version it was read against.
    versions = _known_versions(program) if program else []
    current = policy_read.version_of(None, versions) if versions else None
    if current:
        for row in rows:
            stored = ((row or {}).get("policy") or {}).get("policy_version")
            moved = policy_read.drift(stored, current)
            row["policy_drift"] = {"stale": moved["stale"], "reason": moved["reason"]}
    return call.respond(result={
        "steps": rows,
        "summary": step_policy.summary(rows),
        "program": program,
        "policy_version": current,
    })


@app.route("/api/steps/export", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_steps_export():
    """The citation list a report carries: one line per step, with its sentence."""
    call = current_call()
    program = (request.args.get("program") or "").strip() or None
    rows = step_log.entries(program=program, limit=400, owner=_owner_of(call))
    return call.respond(result={
        "markdown": step_policy.report(rows, program),
        "summary": step_policy.summary(rows),
    })


@app.route("/api/tool_suggestions", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_tool_suggestions():
    """Which tools fit this target, and what the run gate would do with each.

    Read-only. No tool starts, no run record is written, the rate limit is not
    spent, and every verdict comes from the same calls api_run_tool makes in the
    same order, so the panel cannot offer a run the gate then refuses.
    """
    from engine import program_rules

    call = current_call()
    body = _json_body()
    target = str(body.get("target") or "").strip()
    if not target:
        raise ApiDenied("invalid_request", "target is required.", 400)
    raw_program = str(body.get("program") or "").strip()
    program = ""
    if raw_program:
        try:
            program = normalise_program(raw_program)
        except EngagementError as exc:
            raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_program"})
    strict = _scope_mode(body) == "program"
    declared = _declared_entry(body)
    allow_attested = _allow_attested(body)
    source = ""
    lookup = None
    if program:
        lookup, source = _scope_lookup(body, program)

    asset_types: List[str] = []
    scope = None
    scope_note: Optional[str] = None
    if program:
        try:
            if lookup is not None:
                scope = lookup(program)
            elif call.engagements is not None and source != "intigriti":
                engagement = call.engagements.get(program)
                if engagement is not None:
                    scope_note = "the scope file stored for this program"
        except Exception as exc:  # the platform's own error, or anything the lookup raises
            scope_note = "%s could not return this program's scope: %s" % (
                SOURCE_LABELS.get(source, "HackerOne"), exc)
        if scope is not None:
            asset_types = list(getattr(scope, "other_assets", {}) or {})

    # The target may be one of the program's own store ids, which a hostname
    # scan cannot check: the panel then offers the tool that can read it.
    from engine.hackerone_api import unmatchable_asset_for

    store_asset = unmatchable_asset_for(scope, target) if scope is not None else {}
    # The policy is a separate gate from the scope, and it is read even when the
    # scope came from a stored engagement. An unreadable policy is not a reason
    # to allow: it refuses, unless the caller accepted a recorded posture.
    #
    # One verdict per tool class, not one for the panel: a program whose policy
    # forbids automated scanners refuses the scanners and still permits the tools
    # that send the one request a person would send. A single verdict for the whole
    # panel made that sentence a dead end, which is the state this replaces.
    policy_verdicts: Dict[str, Optional[Dict[str, Any]]] = {}

    def verdict_for(tool_class: str) -> Optional[Dict[str, Any]]:
        if tool_class not in policy_verdicts:
            policy_verdicts[tool_class] = _program_policy(
                scope, allow_attested, program, tool_class)
        return policy_verdicts[tool_class]

    plan = scan_planner.suggest_tools(
        target, registry().public_tools(), asset_types, store_asset=store_asset
    )
    cache: Dict[Any, Dict[str, Any]] = {}
    candidates = []
    for item in plan["candidates"]:
        tool = item["tool"]
        tool_class = program_rules.tool_class(tool.get("id"))
        verdict = _suggestion_verdict(
            call,
            program,
            list(item["argv"]),
            declared,
            lookup,
            allow_attested,
            strict,
            tool_class,
            cache,
            store_asset,
            tool.get("id"),
            verdict_for(tool_class),
            source,
        )
        candidates.append(
            {
                "id": tool.get("id"),
                "name": tool.get("name"),
                "argv": list(item["argv"]),
                "reason": item["reason"],
                "origin": item["origin"],
                "runnable": verdict["runnable"],
                "ticked": verdict["runnable"],
                "refused_reason": verdict.get("reason"),
                # A row the class filter cannot clear stays in the list with the
                # question it is waiting on, so the catalogue reads as decisions
                # to be made rather than as a tool that is silently missing.
                "question": verdict.get("question"),
                "class_filter": verdict.get("class_filter"),
            }
        )
    return call.respond(
        result={
            "target": target,
            "detected_type": plan["detected_type"],
            "program": program or None,
            "program_source": source or None,
            "scope_source": scope_note,
            "policy": policy_verdicts.get(program_rules.CLASS_AUTOMATED),
            # One verdict per class, so a caller can see why a passive tool is
            # offered where an automated one is refused, in the policy's words.
            "policy_by_class": policy_verdicts,
            "notes": plan["notes"],
            "candidates": candidates,
            "runnable_count": sum(1 for item in candidates if item["runnable"]),
        }
    )


def _program_scope(lookup: Any, program: str) -> Any:
    """The program's scope record, fetched once for the whole run.

    The workflow needs three things out of it - the asset types, the policy text
    the rules check reads, and the policy text the run keeps - and asking three
    times would mean three lookups for one answer.
    """
    if lookup is None:
        return None
    try:
        return lookup(program)
    except Exception:  # noqa: BLE001 - the recon itself does not depend on it
        return None


def _asset_types_for(lookup: Any, program: str) -> List[str]:
    """The program's non-host asset types, which the what-to-test map reads."""
    if lookup is None:
        return []
    try:
        scope = lookup(program)
    except Exception:  # noqa: BLE001 - the recon itself does not depend on it
        return []
    if scope is None:
        return []
    return list(getattr(scope, "other_assets", {}) or {})


def _scope_policy(lookup: Any, program: str) -> Optional[str]:
    """The program's live policy text, for the rules check the chain runs itself.

    The chain makes one request of its own account now - does this path answer -
    so it asks the same question the run gate asks before a tool starts. The
    profile can answer that on its own, but the live text is what shows a profile
    has gone stale, and the caller already has it in hand.
    """
    if lookup is None:
        return None
    try:
        scope = lookup(program)
    except Exception:  # noqa: BLE001 - the recon itself does not depend on it
        return None
    return getattr(scope, "policy", None) if scope is not None else None


def _route_check_cap(body: Dict[str, Any]) -> int:
    """How many candidate paths this run may ask about. 0 turns the check off."""
    raw = body.get("max_route_checks")
    if raw is None:
        return recon.DEFAULT_ROUTE_CHECKS
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "max_route_checks must be a whole number.", 400)
    return max(0, min(value, 50))


def _pipeline_cap(body: Dict[str, Any]) -> int:
    """How many checks the pipeline may run. 0 is allowed and runs nothing."""
    raw = body.get("max_checks")
    if raw is None:
        return pipeline.DEFAULT_MAX_CHECKS
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "max_checks must be a whole number.", 400)
    return max(0, min(value, pipeline.MAX_CHECKS))


def _pipeline_requests(body: Dict[str, Any]) -> int:
    """How many requests the whole pipeline may send, as the tools count them."""
    raw = body.get("max_requests")
    if raw is None:
        return pipeline.DEFAULT_MAX_REQUESTS
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "max_requests must be a whole number.", 400)
    return max(0, min(value, pipeline.MAX_REQUESTS))


def _pipeline_rate(body: Dict[str, Any]):
    """The per-host rate the caller set, or None to let the program's rate apply.

    None is not the same as the default: it means the caller did not say, so the
    rate the program published as a number is used, and this app's default only
    when the program published none.
    """
    raw = body.get("per_host_per_minute")
    if raw is None or str(raw).strip() == "":
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "per_host_per_minute must be a whole number.", 400)


def _pipeline_int(body: Dict[str, Any], key: str, default: int) -> int:
    raw = body.get(key)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "%s must be a whole number." % key, 400)


def _live_hosts(report: Dict[str, Any], limit: int = 3) -> List[str]:
    """The hosts the chain found alive, in the order it ranked them.

    Alive means the DNS step answered for the name with at least one address.
    A host that did not resolve is not a host to scan, and an empty list here is
    what turns into the nothing_to_scan state rather than an empty scan list.
    """
    steps = report.get("steps") or {}
    resolved = (steps.get("subdomains") or {}).get("resolved_hosts") or []
    by_host = {item.get("host"): item for item in (steps.get("dns") or {}).get("hosts") or []}
    live: List[str] = []
    for host in resolved:
        record = by_host.get(host) or {}
        if record.get("state") != recon.states.ANSWERED or not record.get("addresses"):
            continue
        if host not in live:
            live.append(host)
        if len(live) >= limit:
            break
    return live


def _workflow_findings(report: Dict[str, Any], scans: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The chain's findings and the scans', deduplicated and worst first."""
    found: List[Dict[str, Any]] = list(report.get("findings") or [])
    for scan in scans or []:
        found.extend(scan.get("findings") or [])
    return findings_model.sort_findings(findings_model.dedupe(found))


def _net_guard():
    """The guard's own names for the lists a run can be installed with."""
    from engine import net_guard

    return net_guard


RECON_CHILD_MODULE = "engine.recon_child"
INVENTORY_CHILD_MODULE = "engine.inventory_child"
# What a chain run is allowed to take, wall clock. The child has its own cap on
# every source it reads and on every request it makes; this is the outer one, so
# a chain that hangs is a run that ended rather than a worker that never returns.
RECON_CHILD_TIMEOUT = runner.MAX_TIMEOUT

SCOPE_RULE_PROGRAM = "program_scope"
SCOPE_RULE_SINGLE = "single_target"

# The codes a scope decision can carry on the run record, and nothing else: a reader
# counting refusals later reads a closed set, not whatever a caller happened to write.
SCOPE_ALLOWED = None
SCOPE_REFUSED = "scope_refused"
SCOPE_NOT_APPROVED = "scope_not_approved"
SCOPE_ERROR_CODES = (SCOPE_REFUSED, SCOPE_NOT_APPROVED)


def _scope_record(entries: Optional[Sequence[str]], source: str,
                  judged: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """The scope a check ran under, and every connection the guard judged on it.

    Kept with the run rather than inside the tool result, because the question a later
    reader asks - how many connections were refused for scope, against how many judged -
    is a query over records, not an excavation of responses. The allow decision is kept
    with the refusal for exactly that reason: a record holding only refusals has no
    denominator. `hash` is over the entries in a fixed order, so two runs can be compared
    by what they were authorised for without keeping the list twice.
    """
    wanted = [str(entry) for entry in (entries or []) if str(entry or "").strip()]
    digest = (hashlib.sha256("\n".join(sorted(wanted)).encode("utf-8")).hexdigest()
              if wanted else None)
    rows: List[Dict[str, Any]] = []
    # A count is not a log: a payload that reports how many connections it judged without
    # the rows leaves the record with no rows rather than a fabricated one.
    for item in (judged if isinstance(judged, (list, tuple)) else []):
        if not isinstance(item, dict):
            continue
        verdict = str(item.get("verdict") or "")
        # A refusal taken before any connection was made - the pipeline's own check, which
        # never reaches the guard - carries its own code. Anything else is derived from the
        # verdict, and anything outside the closed set is dropped rather than copied.
        declared = item.get("error_code")
        if declared in SCOPE_ERROR_CODES:
            code = declared
        elif verdict == "refused":
            code = SCOPE_REFUSED
        else:
            code = SCOPE_ALLOWED
        rows.append({
            "host": item.get("host"),
            "port": item.get("port"),
            "verdict": verdict or "unknown",
            "error_code": code,
            "cause": item.get("cause"),
        })
    return {
        "source": source,
        "hash": digest,
        "entries": wanted,
        "judged": rows,
        "allowed": sum(1 for row in rows if row["verdict"] == "allowed"),
        "refused": sum(1 for row in rows if row["verdict"] == "refused"),
    }


def _scope_rule(rule: str, sentence: str) -> Dict[str, Any]:
    """Which rule authorised this run, in the run record's own words."""
    return {"rule": rule, "sentence": sentence}


def _recon_report_from(run: Dict[str, Any]) -> Dict[str, Any]:
    """The report the child printed, or a refusal that says why there is none."""
    if run.get("status") != "ok":
        raise ApiDenied(
            "recon_failed",
            "The recon chain did not finish (%s), so there is no report."
            % (run.get("error_code") or run.get("status")),
            502,
            {"status": run.get("status"), "error_code": run.get("error_code")},
        )
    lines = [line for line in str(run.get("stdout") or "").strip().splitlines()
             if line.strip()]
    if not lines:
        raise ApiDenied("recon_failed",
                        "The recon chain finished without a report.", 502)
    try:
        report = json.loads(lines[-1])
    except ValueError:
        raise ApiDenied("recon_failed",
                        "The recon chain's report could not be read.", 502)
    if not isinstance(report, dict):
        raise ApiDenied("recon_failed",
                        "The recon chain's report was not a report.", 502)
    # What the exchange cost and what the guard saw, kept with the report: a run
    # whose page was refused for a reason is readable without a log.
    report["egress"] = {
        "guard_connections": run.get("connections"),
        "declarations": run.get("declarations"),
    }
    return report


def _program_scope_hosts(scope: Any) -> List[str]:
    """The program's in-scope entries, as the guard reads them.

    The values are the assets the engagement record holds - a host, a wildcard zone, a
    CIDR - which is what the guard matches against, through `engine.hostmatch`. The
    reading is the same one the scope check that admitted the run made, so a host the
    program covers is a host the guard admits and a host it does not cover is refused by
    name. An engagement with no assets is already a refusal at load time, so an empty
    list here means the scope could not be read, and the guard then refuses every host
    rather than accepting them.
    """
    hosts: List[str] = []
    for asset in (getattr(scope, "assets", None) or []):
        kind = str(getattr(asset, "kind", "") or "")
        value = str(getattr(asset, "value", "") or "").strip()
        # A wildcard is written `*.example.com` for the guard, the same way the program
        # published it. Read without the star it would cover the apex and miss every
        # subdomain, which is the opposite of the entry it came from.
        label = getattr(asset, "label", None)
        if not label:
            if kind == "wildcard" and value:
                label = value if value.startswith("*.") else "*." + value
            else:
                label = value
        label = str(label or "").strip()
        if label and label not in hosts:
            hosts.append(label)
    return hosts


def _recon_child_report(call, target: str, program: str, *, scope: Any,
                        asset_types: List[str], max_hosts: int, body: Dict[str, Any],
                        run_profile: Any, run_headers: Dict[str, str],
                        handle: Optional[str], allow_attested: bool) -> Dict[str, Any]:
    """The chain, in a child, under the guard, with every host it fetches declared.

    Step 1 used to run in this process, where the guard the runner installs in a
    child cannot reach it. It is a child now, and the child's scope starts empty:
    it holds the run's own target and grows only with a declaration the program's
    scope allowed, so a host the chain discovered is a host the program covered
    and not a host the chain decided to trust.
    """
    from engine import duplex, recon_authority

    # The chain starts tools inside its child, so the operation-set check that
    # `_run_one` makes cannot reach them: the list it is given is the list it may
    # use. A key with no set does not get an empty chain, it gets a refusal, because
    # a chain that quietly ran nothing would look like a target with nothing on it.
    allowed = ops_model.Ops().tools_for(getattr(call, "key_label", None))
    if allowed is None:
        denial = ops_model.Ops().denial(getattr(call, "key_label", None), "recon chain")
        raise ApiDenied(denial["code"], denial["message"], 403, denial["detail"])
    chain_tools = [tool for tool in registry().public_tools()
                   if str((tool or {}).get("id") or "") in allowed]

    job = {
        "target": target,
        "program": program,
        "asset_types": asset_types,
        "tools": chain_tools,
        "max_hosts": max_hosts,
        "timeout": 12,
        "include_endpoints": bool(body.get("include_endpoints", True)),
        "max_route_checks": _route_check_cap(body),
        "policy": getattr(scope, "policy", None) if scope is not None else None,
        "profile": run_profile,
        "allow_attested": allow_attested,
        "session": (call.fields or {}).get("session_material"),
        "headers": run_headers,
    }
    authority = recon_authority.authority_for(scope, target)
    channel = duplex.DeclarationChannel(
        authority.answer_line,
        "the recon chain declares each host before it fetches it, and the program's "
        "scope answers",
    )
    run = runner.run_tool(
        module=RECON_CHILD_MODULE,
        stdin_data=json.dumps(job),
        hackerone_handle=handle,
        program_headers=run_headers,
        # The program's own scope, read as the guard's entries and installed as this
        # child's ceiling. The child still starts at its own target and grows one host per
        # allowed declaration; what the ceiling adds is the refusal - a declaration naming
        # a host the program does not cover meets `ScopeWidened` and is named, instead of
        # relying on the declaration channel alone to be the authority. The ceiling is read
        # by `engine.hostmatch`, the same judgement the scope check that admitted this run
        # made, so a wildcard zone in the program's scope covers the hosts under it here
        # for the same reason a connection to one is allowed there.
        scope_hosts=_program_scope_hosts(scope),
        # The chain's list is the program's scope, answered one declaration at a
        # time: a refusal there is the program's, not the run's target list.
        scope_list_name=_net_guard().PROGRAM_SCOPE_LIST,
        declarations=channel,
        timeout=RECON_CHILD_TIMEOUT,
    )
    return _recon_report_from(run)


def _history_tools(report: Dict[str, Any], scans: List[Dict[str, Any]],
                   chain_scope: Optional[Any] = None,
                   scan_scope: Optional[Any] = None) -> List[Dict[str, Any]]:
    """What the workflow actually used, for the run history.

    The chain is one entry of its own: it is not a registry tool, but it is the
    thing that did the work in step 1, and a history that listed only the scans
    would say the run started with a scanner. Its status uses the same words a
    tool payload uses, so "not_checked" here means what it means everywhere
    else: nothing was actually checked.
    """
    step = (report.get("steps") or {}).get("subdomains") or {}
    state = step.get("state")
    if step.get("partial"):
        chain_status = "partial"
    elif state in ("answered", "empty"):
        chain_status = "ok"
    else:
        chain_status = "not_checked"
    tools: List[Dict[str, Any]] = [
        {
            "id": recon.RECON_TOOL_ID,
            "version": recon.RECON_TOOL_VERSION,
            "status": chain_status,
            # The chain was authorised by the program's scope, one declaration at
            # a time: a wildcard the program published covers the host it found.
            "scope_rule": SCOPE_RULE_PROGRAM,
        }
    ]
    if chain_scope is not None:
        tools[0]["scope"] = _scope_record(
            chain_scope[0], chain_scope[1],
            (report.get("egress") or {}).get("guard_connections") or [])
    for scan in scans or []:
        tools.append(
            {
                "id": scan.get("tool_id"),
                "version": scan.get("tool_version"),
                "status": scan.get("status"),
                # Each scan was authorised for one host, so a redirect to another
                # host is refused even when the program lists it.
                "scope_rule": SCOPE_RULE_SINGLE,
                "verdict": (scan.get("verdict") or {}).get("verdict"),
                "verdict_reason": (scan.get("verdict") or {}).get("reason"),
            }
        )
        if scan_scope is not None:
            judged = list(scan.get("guard") or [])
            # A check the pipeline refused before it started never reached the guard, so it
            # is not in that log. It is a scope decision all the same, and the record keeps
            # it with the code that names it.
            if scan.get("error_code") == SCOPE_NOT_APPROVED:
                judged.append({"host": scan.get("target") or scan.get("host"),
                               "port": None, "verdict": "refused",
                               "error_code": SCOPE_NOT_APPROVED})
            tools[-1]["scope"] = _scope_record(scan_scope[0], scan_scope[1], judged)
    return tools


@app.route("/api/workflow/recon", methods=["POST"])
@tool_route(engagements, keys, access, costly=True)
def api_workflow_recon():
    """Auto Recon: the recon chain first, then a scan of the hosts it found alive.

    Step 1 used to be one enumeration tool, and when that tool found nothing the
    workflow reported a clean zero. It is now the chain's subdomain step, which
    asks several certificate-transparency and host-index sources and says which
    answered, which had nothing, which refused and which were never reached.

    Step 2 scans the hosts that actually resolved, up to three, each checked
    against the program's scope first. The result carries the whole recon report
    - every step, the edge, the what-to-test map, the source ledger and the
    findings - so the workflow shows the picture rather than one tool's stdout.

    When the chain finds no host, or every host it found is out of scope, the
    result keeps the nothing_to_scan state and says why in words. Nothing was
    scanned is not a clean result.
    """
    call = current_call()
    body = _json_body()
    target = str(body.get("target", "")).strip()
    if not target:
        raise ApiDenied("invalid_request", "target is required.", 400)
    program = _require_program(body, [target])
    lookup, source = _scope_lookup(body, program)
    allow_attested = _allow_attested(body)
    strict = _scope_mode(body) == "program"
    call.authorize(program, target, _declared_entry(body), lookup, allow_attested, strict,
                   source=source)

    # A session named by the run is opened and checked here, before anything is
    # fetched: its program, its host, and the program's own rules. A session
    # that does not belong to this run is a refusal, not a run that quietly
    # continues as an anonymous visitor.
    session_note = _attach_session(call, body, target)
    if session_note:
        # The chain's own fetches use the session, so this run did use it even
        # when no tool does. Which tools took it is recorded per tool below.
        session_note["used"] = True
        session_note.pop("reason", None)
        session_note["used_by"] = ["recon"]
    handle = _hackerone_handle(body)
    asset = _scope_asset(call)
    try:
        max_hosts = int(body.get("max_hosts") or recon.DEFAULT_MAX_HOSTS)
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "max_hosts must be a whole number.", 400)
    max_hosts = max(1, min(max_hosts, 50))

    scope = _program_scope(lookup, program)
    # The chain's own requests go to the program's hosts, so the program's
    # required identification goes on them too: a run that skipped it would be
    # traffic the program asked not to receive.
    run_profile = _run_profile(body, program, scope, source)
    run_headers = _run_headers(run_profile, body, source, program=program)
    # The chain's first phase, cited before the chain starts. The child refuses a
    # program whose policy forbids automated testing, with the sentence, so this is
    # the reading that either lets the phase begin or never gets here.
    first_step = _record_step(_step_reading(
        body=body, program=program, scope=scope, kind=step_policy.STEP_RECON_PHASE,
        tool=recon.RECON_TOOL_ID, target=target,
        label="Auto Recon: subdomain enumeration", allow_attested=allow_attested), owner=_owner_of(call))
    report = _recon_child_report(
        call, target, program,
        scope=scope,
        asset_types=list(getattr(scope, "other_assets", {}) or {}) if scope is not None else [],
        max_hosts=max_hosts,
        body=body,
        run_profile=run_profile,
        run_headers=run_headers,
        handle=handle,
        allow_attested=allow_attested,
    )
    policy_steps = _workflow_steps(body, program, scope, report,
                                   allow_attested=allow_attested, first=first_step)
    report["policy_steps"] = policy_steps
    step = report["steps"]["subdomains"]
    result: Dict[str, Any] = {
        "target": target,
        "program": program,
        "policy_steps": policy_steps,
        "step1_subdomains": {
            "state": step.get("state"),
            "partial": step.get("partial"),
            "sentence": step.get("sentence"),
            "count": step.get("count", 0),
            "hosts": [item["host"] for item in (step.get("hosts") or [])[:50]],
            "sources": step.get("outcomes") or [],
        },
        "step2_scans": [],
        "report": report,
        "findings": [],
    }
    if session_note:
        result["session"] = session_note

    live = _live_hosts(report)
    scanner = _group_canonical("web_scanning")
    scans: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []

    if not live:
        result["state"] = "nothing_to_scan"
        result["message"] = (
            "No host under %s resolved, so nothing was scanned. %s "
            "No check ran on any host, and this is not a clean result."
            % (report.get("apex") or target, step.get("sentence") or "")
        ).strip()
        _record(call, scanner, target, "not_checked", 200,
                verdict_model.not_checked(
                    "nothing_to_scan",
                    "Not checked: no host under the target resolved, so no check ran."),
                handle)
    elif scanner is None:
        result["state"] = "nothing_to_scan"
        result["message"] = (
            "%d host(s) resolved, but no web scanner is registered, so nothing was "
            "scanned. This is not a clean result." % len(live)
        )
        _record(call, None, target, "not_checked", 200,
                verdict_model.not_checked(
                    "nothing_to_scan",
                    "Not checked: no web scanner is registered, so no check ran."),
                handle)
    else:
        call.tool_id = scanner.get("id")
        call.tool_version = registry().version_of(scanner)
        for host in live:
            try:
                call.authorize(program, host, _declared_entry(body), lookup, allow_attested,
                               strict, source=source)
            except ApiDenied as denied:
                skipped.append({"target": host, "reason": (denied.detail or {}).get("reason")})
                continue
            call.run_started = True
            run = _run_one(scanner, [host], handle, extra_env=_session_env(call, scanner),
                           scope_hosts=_guard_scope([host]))
            scan = _tool_payload(scanner, run, target=host, asset=asset,
                                 scan_id=call.scan_id)
            _record(call, scanner, host, run.get("status", "ok"), 200,
                    scan["verdict"], handle)
            scans.append(scan)
        result["step2_scans"] = scans
        if skipped:
            result["step2_skipped_out_of_scope"] = skipped
        if not scans:
            result["state"] = "nothing_to_scan"
            result["message"] = (
                "The chain found %d host(s) and every one of them is outside %s's scope, "
                "so nothing was scanned. This is not a clean result." % (len(live), program)
            )

    if session_note and scanner is not None:
        if _session_env(call, scanner) is not None:
            session_note.setdefault("used_by", ["recon"]).append(scanner.get("id"))
        else:
            # The chain used the session; this scanner cannot. Saying so keeps
            # the run from reading as authenticated where only half of it was.
            result["session_note"] = (
                "%s does not declare that it can take session headers, so the scans ran "
                "without the session while the chain's own requests used it."
                % (scanner.get("name") or scanner.get("id") or "the web scanner")
            )

    result["findings"] = _workflow_findings(report, scans)
    # The gate runs here, inside the run: every scan above ran on a host this
    # call was authorised for, and a re-issue is one more request against it.
    result["findings"], validation_summary = _validation_stage(
        call, body, result["findings"], target)
    if validation_summary:
        result["validation"] = validation_summary
    # The order's own count: which of its runs examined something and which did
    # not, kept apart so a scan of three hosts cannot read as three results when
    # only one of them looked.
    result["verdicts"] = verdict_model.tally([scan.get("verdict") for scan in scans])
    # Context, not findings: the host list, the edge in front of it and the
    # networks behind it stay visible without inflating what there is to fix.
    result["context"] = list(report.get("context") or [])
    # Kept for the target's history, so this run can be compared with the next
    # one on the same target. The helper swallows a storage failure: losing the
    # history must not lose the result the caller is waiting for.
    # The page validates a run by id, and a validation that cannot name its run
    # writes its states nowhere: the reader sees them for a minute and then the
    # run is gone. The id travels with the findings and the report.
    result["run_id"] = _record_history(
        call,
        target,
        "workflow",
        result["findings"],
        _history_tools(
            report, scans,
            chain_scope=(_program_scope_hosts(scope), SCOPE_RULE_PROGRAM),
            scan_scope=(_guard_scope([target]), SCOPE_RULE_SINGLE)),
        status="not_checked" if result.get("state") == "nothing_to_scan" else "ok",
        route_checks=report.get("route_checks"),
        context=report.get("context"),
        scope_rule=_scope_rule(
            SCOPE_RULE_PROGRAM,
            "the chain's own requests were authorised by the program's scope, one "
            "declaration per host, and each step-2 scan by the one host it ran on"),
    )
    # Nothing the session carried may come back out in readable form, on any
    # surface: the result, the report inside it, or the findings.
    result = sessions.scrub_document(result, _session_secrets(call), _session_keep(call))
    return call.respond(result=result, extra={"hackerone_handle": handle})


def _inventory_child_report(call, target: str, program: str, *, scope: Any,
                            run_profile: Any, run_headers: Dict[str, str],
                            handle: Optional[str], max_hosts: int,
                            declared_handle: Optional[str] = None,
                            timeout: float = 12) -> Dict[str, Any]:
    """The passive inventory, in a child, under the guard.

    The first run on a program asks one root request per host it allowed, and
    nothing else: no path, no scanner, no redirect followed. It runs in a child
    for the same reason the recon chain does - the guard is a sitecustomize
    module written into a child's sandbox, so a request made in this process
    would not be covered by it.

    The AWS ranges are read here, before the child starts: the child's guard
    holds the program's scope, and the ranges are not the program's host. A read
    that fails refuses the run, because one of the policy's exclusions would
    then be unevaluated.
    """
    from engine import program_scope

    # The child starts tools of its own, so the operation-set check `_run_one` makes
    # cannot reach them: the list it is given is the list it may use, and a key with
    # no set gets a refusal rather than an empty run.
    allowed = ops_model.Ops().tools_for(getattr(call, "key_label", None))
    if allowed is None:
        denial = ops_model.Ops().denial(getattr(call, "key_label", None), "inventory run")
        raise ApiDenied(denial["code"], denial["message"], 403, denial["detail"])
    prefixes, problem = program_scope.load_aws_prefixes()
    if problem:
        raise ApiDenied(
            "aws_ranges_unread",
            "The AWS IP ranges could not be read (%s), and the program excludes the AWS IP "
            "space. No host can be checked against it, so no request was made." % problem,
            503,
            {"reason": "aws_ranges_unread"},
        )
    job = {
        "target": target,
        "program": program,
        "profile": run_profile,
        "headers": dict(run_headers or {}),
        # The handle this request declared, and only that: not the environment's
        # fallback, or both sides of the comparison would come from the same place
        # and the check would be decorative. The deployment's value is read in the
        # child from its own environment (engine/inventory.py).
        "declared_handle": declared_handle,
        "max_hosts": max_hosts,
        "timeout": timeout,
        "aws_prefixes": prefixes,
    }
    run = runner.run_tool(
        module=INVENTORY_CHILD_MODULE,
        stdin_data=json.dumps(job),
        hackerone_handle=handle,
        program_headers=run_headers,
        scope_hosts=_program_scope_hosts(scope),
        scope_list_name=_net_guard().PROGRAM_SCOPE_LIST,
        timeout=RECON_CHILD_TIMEOUT,
    )
    if run.get("status") != "ok" or run.get("timed_out"):
        raise ApiDenied(
            "inventory_failed",
            "The inventory did not finish (%s), so there is no report." % (run.get("status") or "unknown"),
            502,
        )
    try:
        report = json.loads(run.get("stdout") or "")
    except ValueError:
        raise ApiDenied("inventory_failed",
                        "The inventory's report could not be read.", 502)
    if not isinstance(report, dict) or "rows" not in report:
        raise ApiDenied("inventory_failed",
                        "The inventory's report was not a report.", 502)
    return report


@app.route("/api/recon", methods=["POST"])
@tool_route(engagements, keys, access, costly=True)
def api_recon():
    """The recon chain: subdomains, DNS, endpoints, technology, and the network.

    Read-only. It asks public sources and reads the target's own public pages;
    no registered tool starts and no run record is written for a tool. Every
    source reports whether it answered, answered and had nothing, refused, or
    was never reached, and the step sentences say the same in words.
    """
    call = current_call()
    body = _json_body()
    target = str(body.get("target") or "").strip()
    if not target:
        raise ApiDenied("invalid_request", "target is required.", 400)
    program = _require_program(body, [target])
    lookup, source = _scope_lookup(body, program)
    allow_attested = _allow_attested(body)
    strict = _scope_mode(body) == "program"
    call.authorize(program, target, _declared_entry(body), lookup, allow_attested, strict,
                   source=source)
    # Recon puts requests on the program's hosts, so the code of conduct's
    # questions are asked before it starts, not after a plan is built.
    recon_conduct = _intigriti_conduct_or_deny(body, program)
    if recon_conduct is not None:
        call.fields["intigriti_conduct"] = recon_conduct
    # Recon puts requests on the program's hosts, so Bugcrowd's review question is
    # asked before it starts and its stop condition is carried into the plan.
    recon_bugcrowd = _bugcrowd_conduct_or_deny(body, program)
    if recon_bugcrowd is not None:
        call.fields["bugcrowd_conduct"] = recon_bugcrowd

    asset_types: List[str] = []
    scope = None
    if lookup is not None:
        try:
            scope = lookup(program)
        except Exception:  # noqa: BLE001 - the recon itself does not depend on it
            scope = None
        if scope is not None:
            asset_types = list(getattr(scope, "other_assets", {}) or {})

    try:
        max_hosts = int(body.get("max_hosts") or recon.DEFAULT_MAX_HOSTS)
    except (TypeError, ValueError):
        raise ApiDenied("invalid_request", "max_hosts must be a whole number.", 400)
    max_hosts = max(1, min(max_hosts, 50))

    run_profile = _run_profile(body, program, scope, source)
    run_headers = _run_headers(run_profile, body, source, program=program)
    if bool(body.get("inventory")):
        # The first run: passive enumeration, the program's exclusions, one number
        # for the estate's pace, and one root request per host that passed. It is
        # its own report, and it asks nothing this route's own gates did not allow:
        # the target was authorised above and the headers were built from the
        # profile, so a run that cannot form the User-Agent never reaches here.
        report = _inventory_child_report(
            call, target, program,
            declared_handle=(str(body.get("hackerone_handle") or "").strip() or None),
            scope=scope,
            run_profile=run_profile,
            run_headers=run_headers,
            handle=_hackerone_handle(body),
            max_hosts=max_hosts,
        )
        # The history and the envelope read a recon report's shape, and the
        # inventory is one: the discovery step is the subdomain step under the
        # name this report gives it, and there is no route check because there is
        # no path to check.
        report.setdefault("steps", {})["subdomains"] = dict(
            report["steps"].get("discovery") or {})
        report["route_checks"] = {
            "state": "disabled",
            "sentence": (
                "No path was asked for: this run asks one root request per host that passed "
                "scope, and nothing else."),
        }
        report.setdefault("findings", [])
        report.setdefault("context", [])
        report["run_id"] = _record_history(
            call, target, "recon", [], _history_tools(
                report, [],
                chain_scope=(_program_scope_hosts(scope), SCOPE_RULE_PROGRAM)),
            status="partial" if report.get("stopped") else "ok",
            route_checks=report.get("route_checks"),
            context=report.get("context"),
            scope_rule=_scope_rule(
                SCOPE_RULE_PROGRAM,
                "every request was authorised by the program's scope, one root request per "
                "host, and the policy's own exclusions were applied before it"),
        )
        return call.respond(result=report, extra={
            "hackerone_handle": _hackerone_handle(body),
            "inventory": True,
        })
    first_step = _record_step(_step_reading(
        body=body, program=program, scope=scope, kind=step_policy.STEP_RECON_PHASE,
        tool=recon.RECON_TOOL_ID, target=target,
        label="Auto Recon: subdomain enumeration", allow_attested=allow_attested), owner=_owner_of(call))
    report = _recon_child_report(
        call, target, program,
        scope=scope,
        asset_types=asset_types,
        max_hosts=max_hosts,
        body=body,
        run_profile=run_profile,
        run_headers=run_headers,
        handle=_hackerone_handle(body),
        allow_attested=allow_attested,
    )
    report["policy_steps"] = _workflow_steps(
        body, program, scope, report, allow_attested=allow_attested, first=first_step)
    # The scan pipeline, when the caller asks for it: the map decides which tool
    # runs on which parameter, and every result lands in this same run.
    if body.get("pipeline") or body.get("pipeline_plan"):
        # The profile is the source's: an Intigriti program's rules are built
        # from its fields, a HackerOne program's from the profile a person read.
        profile, _program_record = _program_profile(body, program)
        # The account question, decided from the platform's own record read here. When it
        # cannot be read the plan is refused with `eligibility_not_decided` rather than
        # planned and hoped for.
        eligibility = _scan_eligibility(body, program, profile, _program_source(body))
        planned = pipeline.plan(
            report,
            registry().public_tools(),
            profile=profile,
            eligibility=eligibility,
            # One attestation travels to the planner; each platform's gate reads
            # the questions it asks out of it, and neither reads the other's.
            attestation=_intigriti_attestation(body) or _bugcrowd_attestation(body),
            max_checks=_pipeline_cap(body),
            workers=_pipeline_int(body, "workers", pipeline.DEFAULT_WORKERS),
            check_timeout=_pipeline_int(body, "check_timeout_seconds",
                                        pipeline.DEFAULT_CHECK_TIMEOUT),
            per_host_per_minute=_pipeline_rate(body),
            max_requests=_pipeline_requests(body),
            # The consent the gate needed to let this run start travels to the
            # stage, so validation does not take a permission the run did not.
            allow_unstated_posture=_allow_attested(body),
        )
        if body.get("pipeline_plan"):
            # The plan before anything runs: the cap, the concurrency and the
            # checks are visible while nothing has been sent.
            report["pipeline"] = planned
        else:
            # The hosts this route's own `call.authorize` admitted, handed to the
            # pipeline: a check whose arguments name a host outside them is refused
            # there rather than trusted because the plan asked for it.
            outcome = pipeline.run(planned, target=target, asset=_scope_asset(call),
                                   approved_hosts=_guard_scope([target]))
            report["pipeline"] = outcome
            if planned.get("state") == "ready":
                report["findings"] = list(report.get("findings") or []) + list(
                    outcome.get("findings") or []
                )
                report["context"] = list(report.get("context") or []) + list(
                    outcome.get("context") or []
                )
                if outcome.get("diagnostics"):
                    report.setdefault("diagnostics", []).extend(outcome["diagnostics"])
    # Kept for the target's history, with the attestation it ran under. A scan
    # that answered the code of conduct's questions has to keep them with the
    # run: the envelope carries them back to the caller who just ran it, and the
    # history is what a report written next week is composed from.
    report["run_id"] = _record_history(
        call,
        target,
        "recon",
        report.get("findings") or [],
        _history_tools(report, [],
                       chain_scope=(_program_scope_hosts(scope), SCOPE_RULE_PROGRAM)),
        status="ok",
        route_checks=report.get("route_checks"),
        context=report.get("context"),
        scope_rule=_scope_rule(
            SCOPE_RULE_PROGRAM,
            "the chain's own requests were authorised by the program's scope, one "
            "declaration per host"),
    )
    return call.respond(result=report, extra={
        "hackerone_handle": _hackerone_handle(body),
        # What the researcher attested to, in their own words, beside the run it
        # was given for. A report composed from this run carries it forward.
        "intigriti_conduct": call.fields.get("intigriti_conduct"),
        "bugcrowd_conduct": call.fields.get("bugcrowd_conduct"),
    })


@app.route("/api/smart_scan", methods=["POST"])
@tool_route(engagements, keys, access, costly=True)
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
    lookup, source = _scope_lookup(body, program)
    lookup = _memo_lookup(lookup)
    call.fields["scope_lookup"] = lookup
    allow_attested = _allow_attested(body)
    strict = _scope_mode(body) == "program"
    call.authorize(program, target, _declared_entry(body), lookup, allow_attested, strict,
                   source=source)

    # The program's own rule about automated tools, asked here as every other door
    # asks it. This route ran tools without reading the sentence at all, which is
    # the door today's failure walked through: four programs, ten requests, and the
    # automation sentence read afterwards, in another place.
    call.fields["policy_gate"] = _policy_gate_or_deny(
        body, program, lookup, allow_attested, program_rules.CLASS_AUTOMATED)
    call.fields["credential"] = _preflight_hackerone_credentials()
    plans = scan_planner.plan_for_target(target, registry().public_tools())
    if not plans:
        raise ApiDenied(
            "tool_not_found",
            "No compatible tool is registered for this target type.",
            404,
            {"detected_type": target_type},
        )
    handle = _hackerone_handle(body)
    _attach_session(call, body, target)
    results = []
    session_tools = []
    policy_steps: List[Dict[str, Any]] = []
    for plan in plans:
        tool = plan["tool"]
        call.tool_id = tool.get("id")
        call.tool_version = registry().version_of(tool)
        took, env = _session_for_tool(call, tool)
        session_tools.append({"id": tool.get("id"), "used": bool(took.get("used"))})
        call.run_started = True
        run = _run_one(tool, plan["argv"], handle, extra_env=env,
                       scope_hosts=_guard_scope([target]))
        payload = _tool_payload(tool, run, target=target, asset=_scope_asset(call),
                                 scan_id=call.scan_id)
        _record(call, tool, target, run.get("status", "ok"), 200,
                payload["verdict"], handle)
        # One citation per tool run: the smart scan is several steps, and a single
        # reading for the whole scan is the granularity that failed.
        step_entry = _record_step(_step_reading(
            body=body, program=program, scope=_program_scope(lookup, program),
            kind=step_policy.STEP_TOOL_RUN, tool=str(tool.get("id")),
            target=target, label=str(tool.get("name") or tool.get("id")),
            allow_attested=allow_attested), owner=_owner_of(call))
        payload["step_policy"] = step_entry
        policy_steps.append(step_entry)
        if (call.fields or {}).get("session"):
            payload["session"] = dict(took)
        results.append(payload)
    collected = findings_model.sort_findings(
        findings_model.dedupe(
            finding for item in results for finding in item.get("findings") or []
        )
    )
    if (call.fields or {}).get("session"):
        _note_tools(call, session_tools)
    # The gate runs here, inside the run: every tool above ran on a target this
    # call was authorised for, and a re-issue is one more request against it.
    collected, validation_summary = _validation_stage(call, body, collected, target)
    # Everything the tools produced goes through the same redaction before it is
    # recorded, returned or exported.
    _secrets = _session_secrets(call)
    if _secrets:
        _keep = _session_keep(call)
        collected = sessions.scrub_document(collected, _secrets, _keep)
        results = sessions.scrub_document(results, _secrets, _keep)
    run_id = _record_history(
        call, target, "smart_scan", collected,
        [{"id": item.get("tool_id"), "version": item.get("tool_version"),
          "status": item.get("status"),
          "verdict": (item.get("verdict") or {}).get("verdict"),
          "verdict_reason": (item.get("verdict") or {}).get("reason"),
          # One host was authorised for these tools, so a redirect to another
          # host is refused even when the program lists it.
          "scope_rule": SCOPE_RULE_SINGLE}
         for item in results],
        scope_rule=_scope_rule(
            SCOPE_RULE_SINGLE,
            "each tool ran on the one target this call was authorised for"),
    )
    # What the whole order of runs was worth: the runs that can be billed, the
    # ones that examined nothing, and never one number for both.
    verdicts = verdict_model.tally([item.get("verdict") for item in results])
    # One line per tool, each on its own verdict, and a total only when every
    # billable line is priced. This build supplies no prices, so the order says
    # what it can bill and that it is not priced, rather than inventing a number.
    billing = billing_model.order(
        [billing_model.line(item.get("tool_id"), item.get("verdict")) for item in results],
        target=target)
    # One line per tool: what it decided, in its own words, and what the run
    # therefore supports. Built from the results and the verdict tally, never
    # from a decision of its own - engine/tool_lines.py is a reading, not a
    # second verdict engine.
    lines = tool_lines_model.build(results, verdicts)
    decorated = sessions.scrub_document(
        _decorate_result({"findings": collected, "results": results}, "the scan"),
        _session_secrets(call), _session_keep(call))
    collected = decorated.get("findings") or collected
    return call.respond(
        result={
            "target": target,
            "detected_type": target_type,
            "findings": collected,
            "validation": validation_summary,
            "summary": decorated["summary"],
            "diagnostics": decorated.get("diagnostics") or [],
            "no_findings_line": decorated.get("no_findings_line"),
            "raw_output": decorated["raw_output"],
            "error_output": decorated["error_output"],
            "stdout_lines": decorated["stdout_lines"],
            "stderr_lines": decorated["stderr_lines"],
            "run_id": run_id,
            "session": dict(call.fields["session"]) if call.fields.get("session") else None,
            "session_note": call.fields.get("session_note"),
            "tools_run": len(results),
            "checks_not_run": sum(
                1 for item in results if item.get("status") == "not_checked"
            ),
            "tool_lines": lines["lines"],
            "tool_counts": lines["counts"],
            "supports": lines["supports"],
            "tool_line_sentence": lines["sentence"],
            "verdicts": verdicts,
            "billing": billing,
            "results": results,
            "policy_steps": policy_steps,
        },
        extra={"hackerone_handle": handle},
    )


@app.route("/api/simulate/<tool_id>", methods=["POST"])
@tool_route(engagements, keys, access, costly=True)
def api_simulate(tool_id: str):
    call = current_call()
    tool = registry().get(tool_id)
    if tool is None:
        raise ApiDenied("tool_not_found", "Tool not found.", 404, {"tool_id": tool_id})
    call.tool_id = tool.get("id")
    call.tool_version = registry().version_of(tool)
    _require_operation(tool)
    try:
        script = registry().script_path(tool)
    except RegistryError as exc:
        raise ApiDenied("tool_file_missing", str(exc), 404)
    if not os.path.isfile(script):
        raise ApiDenied("tool_file_missing", "Tool script is missing on the server.", 404)
    if os.path.join(BASE_DIR, "engine") not in sys.path:
        sys.path.insert(0, os.path.join(BASE_DIR, "engine"))
    try:
        from engine.tool_simulator import simulate_tool
    except ImportError as exc:
        raise ApiDenied("internal_error", "Simulator unavailable: %s" % exc, 500)
    # The scenarios run the tool, so they run through the runner: scrubbed
    # environment, sandbox cwd. Starting the script directly here would hand it
    # the server's environment.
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


def _limits_view(call: ApiCall) -> Dict[str, Any]:
    """What one key is allowed, and what is left. One function, two surfaces.

    The settings panel and the admin view both read this, so the number a holder is
    shown and the number the operator is shown cannot drift apart.
    """
    numbers = call.numbers or {}
    quota_status = None
    if numbers:
        try:
            quota_status = quota_model.QUOTA.status(call.account_id, numbers["daily_quota"])
        except Exception:  # noqa: BLE001 - a counter that cannot be read is not a refusal
            quota_status = None
    return {
        "key_label": call.key_label,
        "active": True,
        "account": call.account_id,
        "plan": numbers.get("plan"),
        "plan_label": numbers.get("plan_label"),
        "rate_limit_per_minute": numbers.get("rate_limit_per_minute"),
        "daily_quota": numbers.get("daily_quota"),
        "max_concurrency": numbers.get("max_concurrency"),
        "limits_source": numbers.get("source"),
        "limits_expires_at": numbers.get("expires_at"),
        "key_expires_at": numbers.get("key_expires_at"),
        "quota": quota_status,
    }


@app.route("/api/whoami", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_whoami():
    """A cheap check that a presented key is real, and what it is allowed.

    The key gate has already run, so reaching this line means the key is known and
    active. It answers with the label, the plan, the three numbers this key runs
    under, what is left of today's quota, when that quota resets and when the key
    expires: the same numbers the admin view shows, from the same function. It
    never returns the hash, and it never spends the costly quota - a sign-in check
    is not a scan.
    """
    call = current_call()
    return call.respond(result=_limits_view(call))


# How long one list load may spend reading policies it has not read before. Reading
# a program's policy is a parse of its own text; a 592-program account is around
# twenty seconds of it, which is worth doing once and is not worth running into the
# function's sixty-second limit for.
AUTOMATION_BADGE_BUDGET_SECONDS = 25.0


def _automation_store():
    """The badge cache's own store, or None when it cannot be reached.

    A badge cache that is unavailable is a cache miss, not a failed request: the
    list still answers, every row says `not stated`, and nothing claims a policy
    was read when it was not. It is a store of its own: a cache that writes into
    the access document can create a document the access layer cannot read.
    """
    from engine import program_automation

    try:
        return program_automation.store_from_env()
    except Exception:  # noqa: BLE001 - see the docstring
        return None


def _hunt_population(result: Dict[str, Any], username: str = "") -> Dict[str, Any]:
    """Which of these programs a hunt would run over now, computed from the profiles.

    The list answers "what can this account work on". That is not the same set as
    "what a hunt would run over": a program nobody has read a policy for, a profile
    past its freshness limit, and a policy that forbids automated testing all leave
    the second set while staying in the first. The set is computed on every load
    from the profiles and this response, so a program that changes leaves it without
    anyone editing a list.

    The policy text this response itself carried is what an old profile is re-read
    against, so the answer costs no extra request. Only profiled handles are read
    for, which is a handful rather than the whole list.
    """
    from engine import hackerone_api

    programs = result.get("programs") or []
    texts: Dict[str, str] = {}
    for program in programs:
        if not isinstance(program, dict):
            continue
        handle = program.get("handle") or ""
        if not handle or program_profiles.get_profile(handle) is None:
            continue
        read = hackerone_api.list_policy_read(username, handle)
        policy = (read or {}).get("policy")
        if policy:
            texts[handle] = policy
    try:
        # The list was read by this request, so that read is the verification
        # time for the platform's fields. The scope was not read here, so the
        # asset fields stay unknown and no member is authorized by this answer.
        return hunt_population.members(
            programs, texts=texts,
            verified_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    except Exception as exc:  # noqa: BLE001 - a population that cannot be computed is named
        # The list is still the list. A population that could not be computed says
        # so rather than showing an empty set that reads as "nothing to hunt".
        return {"reader": hunt_population.READER, "count": None, "members": [],
                "handles": [], "excluded": [], "excluded_count": None,
                "error": str(exc)}


def _badge_programs(result: Dict[str, Any], username: str = "") -> None:
    """Put an automation badge on every row, from what has already been read.

    Two sources, in the order they are trusted. A badge this deployment stored before
    is shown as it stands. A program with no stored badge is badged from the policy
    the list response itself carried - the text is already here, so no second request
    is made - and that entry records itself as a list read. A program the list carried
    no policy for stays `not read yet`, which is not the claim that its policy is
    silent.

    The store is read once and written once: the list badges hundreds of rows, and a
    read and a write per row would be hundreds of round trips for one panel.
    """
    from engine import program_automation

    store = _automation_store()
    entries = program_automation.load_entries(store)
    added = False
    read_here = 0
    unread = 0
    started = time.monotonic()
    for program in result.get("programs") or []:
        if not isinstance(program, dict):
            continue
        handle = program.get("handle") or ""
        entry = entries.get(program_automation.cache_key(handle))
        if not (isinstance(entry, dict) and entry.get("badge") in program_automation.BADGES):
            # Reading a policy is the expensive half of this route, and a large
            # account is hundreds of policies. The budget keeps one panel load from
            # running into the function's own limit: what is read is kept, and the
            # rest stays `not read yet` for the next load rather than being lost with
            # the whole response.
            if time.monotonic() - started < AUTOMATION_BADGE_BUDGET_SECONDS:
                entry = _badge_from_list(entries, username, handle)
                added = added or entry is not None
                read_here += 1 if entry is not None else 0
        # A cache miss is `not_read`, not `not_stated`: nothing has claimed the
        # policy is silent, because nothing has read it at this hash.
        badge = (entry or {}).get("badge") or program_automation.NOT_READ
        if badge == program_automation.NOT_READ:
            unread += 1
        program["automation"] = badge
        program["automation_label"] = program_automation.LABELS[badge]
        program["automation_source"] = "cached" if entry else "not_read"
    if added:
        program_automation.save_entries(store, entries)
    # What this load did, so a panel that still shows `not read yet` on some rows can
    # say whether that is a policy with no text or a budget that ran out.
    result["automation_read"] = {"badged_this_load": read_here, "still_not_read": unread}


def _badge_from_list(entries: Dict[str, Any], username: str, handle: str) -> Optional[Dict[str, Any]]:
    """The badge this program's own policy earns, from the text the list returned.

    Returns the entry to show, or None when the list carried no policy text for this
    program. The entry is applied to the document in memory as a list read; a stored
    scope read is never replaced by it (`program_automation.remember_in` refuses that),
    and the row shows the verdict either way, because the text was read in this
    response whether or not the store takes it.
    """
    from engine import hackerone_api, program_automation

    if not handle or not username:
        return None
    read = hackerone_api.list_policy_read(username, handle)
    if read is None:
        return None
    badge = program_automation.badge(read.get("brief"))
    policy_text_sha256 = program_automation.policy_hash(read.get("policy"))
    program_automation.remember_in(
        entries,
        handle,
        badge,
        source=program_automation.SOURCE_PROGRAM_LIST,
        policy_text_sha256=policy_text_sha256,
    )
    # When the write was refused because a stronger reading stands, that reading is
    # the one to show.
    stored = entries.get(program_automation.cache_key(handle))
    if isinstance(stored, dict) and stored.get("badge") in program_automation.BADGES:
        return stored
    return {
        "badge": badge,
        "source": program_automation.SOURCE_PROGRAM_LIST,
        "policy_text_sha256": policy_text_sha256,
        "scope_text_sha256": None,
    }


def _remember_program_badge(handle: str, result: Dict[str, Any]) -> None:
    """Cache the badge the card just earned, against the policy it was read from."""
    from engine import program_automation

    store = _automation_store()
    brief = result.get("brief") if isinstance(result, dict) else None
    badge = program_automation.badge(brief)
    # Two hashes, because opening a program reads two things: the policy prose, which
    # the list also carries, and the scope assembly, which only this read has. The
    # prose hash is the same value the list path would compute, so the two readings
    # of one policy can be compared; the scope hash is not written by the list path
    # at all, so it never claims to cover text that path did not read.
    policy = (result or {}).get("policy")
    program_automation.remember(
        store,
        handle,
        badge,
        source=program_automation.SOURCE_PROGRAM_SCOPE,
        policy_text_sha256=program_automation.policy_hash(policy),
        scope_text_sha256=program_automation.policy_hash(
            program_automation.policy_text(
                policy=policy,
                in_scope=[asset.get("asset_identifier") for asset in (result or {}).get("assets") or []
                          if isinstance(asset, dict)],
                out_of_scope=[asset.get("asset_identifier") for asset in (result or {}).get("exclusions") or []
                              if isinstance(asset, dict)],
            )
        ),
    )
    if isinstance(result, dict):
        result["automation"] = badge
        result["automation_label"] = program_automation.LABELS[badge]


@app.route("/api/hackerone/programs", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_hackerone_programs():
    """The programs this account can work on, mapped defensively.

    Only fields HackerOne actually returned are passed on, and the raw key names
    come back with the list so a mapping that turns out wrong can be corrected
    from the response instead of a guess.
    """
    from engine import hackerone_api

    call = current_call()
    username, token = _require_hackerone_credentials()
    try:
        result = hackerone_api.fetch_programs(username, token)
    except hackerone_api.HackerOneError as exc:
        raise _hackerone_failure(exc)
    _badge_programs(result, username)
    result["population"] = _hunt_population(result, username)
    return call.respond(result=result)


@app.route("/api/hackerone/programs/<handle>/scope", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_hackerone_program_scope(handle: str):
    """One program: its own fields, its structured scope, its exclusions."""
    from engine import hackerone_api

    call = current_call()
    username, token = _require_hackerone_credentials()
    try:
        result = hackerone_api.fetch_program_detail(handle, username, token)
    except hackerone_api.HackerOneError as exc:
        raise _hackerone_failure(exc)
    _remember_program_badge(handle, result)
    return call.respond(result=result)


@app.route("/api/hackerone/check", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_hackerone_check():
    """Ask HackerOne who the supplied credentials belong to.

    A 200 with ok true means the token is real and names the account. A 200 with
    ok false means HackerOne refused it. A 502 means the check could not run,
    which the panel shows as "could not check" rather than a bad credential. The
    credentials are never stored, logged or echoed; only the username HackerOne
    returns is.
    """
    from engine import hackerone_api

    call = current_call()
    username = (request.headers.get(hackerone_api.USERNAME_HEADER) or "").strip()
    token = (request.headers.get(hackerone_api.TOKEN_HEADER) or "").strip()
    if not username or not token:
        raise ApiDenied(
            "invalid_request",
            "Send both %s and %s, or neither."
            % (hackerone_api.USERNAME_HEADER, hackerone_api.TOKEN_HEADER),
            400,
            {"reason": "hackerone_credentials_incomplete"},
        )
    try:
        identity = hackerone_api.fetch_identity(username, token)
    except hackerone_api.HackerOneCredentialsRejected as exc:
        return call.respond(
            result={"ok": False, "reason": "credentials_rejected", "message": str(exc)}
        )
    except hackerone_api.HackerOneUnavailable as exc:
        raise ApiDenied("upstream_unavailable", str(exc), 502, {"reason": "hackerone_unavailable"})
    return call.respond(
        result={
            "ok": True,
            "username": identity["username"],
            "name": identity.get("name") or None,
        }
    )


@app.route("/api/intigriti/programs", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_intigriti_programs():
    """The programs this Intigriti account can see, mapped defensively.

    Only fields the response actually carried are passed on, and the enum ids
    come back beside their values so a mapping that turns out wrong can be
    corrected from the response instead of from a guess.
    """
    from engine import intigriti_api

    call = current_call()
    pat, _username = _require_intigriti_credentials()
    try:
        result = intigriti_api.fetch_programs(pat)
    except intigriti_api.IntigritiError as exc:
        raise _intigriti_failure(exc)
    return call.respond(result=result)


@app.route("/api/intigriti/programs/<program_id>", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_intigriti_program(program_id: str):
    """One program: its scope, its rules of engagement, and what they enforce.

    The gate and the rate in this response are the ones a scan would run under,
    read by the same functions the pipeline uses, so the panel can show a
    program's posture before anything is sent.
    """
    from engine import intigriti_api, intigriti_profile, pipeline

    call = current_call()
    pat, username = _require_intigriti_credentials()
    try:
        record = intigriti_api.fetch_program(program_id, pat)
    except intigriti_api.IntigritiError as exc:
        raise _intigriti_failure(exc)
    scope = intigriti_api.scope_from(record)
    profile = intigriti_profile.build_profile(record, username=username)
    headers, problems = intigriti_profile.headers_of(profile)
    # The gate and the rate are the pipeline's own readings, not a second
    # calculation of the same fields: what this route shows is what a scan
    # against this program would run under.
    gate = pipeline.gate_for(profile, handle=username)
    rate = pipeline.rate_for(profile, None)
    from engine import intigriti_report

    result = {
        "source": "intigriti",
        # What the manifest tool would print, from the same record: the asset
        # inventory with its tiers, the rules as fields, the gaps a run has to
        # respect, and the limits of what the API could tell us. A card that
        # looked complete when the API returned nothing would be the same defect
        # as a tool that reports clean without checking.
        "manifest": intigriti_report.manifest_from_record(record, username=username),
        "program": {
            "id": record.program_id,
            "handle": record.handle,
            "name": record.name,
            "status": record.status,
            "type": record.type,
            "confidentiality": record.confidentiality,
            "following": record.following,
            "min_bounty": record.min_bounty,
            "max_bounty": record.max_bounty,
            "web_link": record.web_link,
        },
        "scope": {
            "domains_version_id": record.domains_version_id,
            "domains_created_at": record.domains_created_at,
            "counts": scope.counts,
            "matchable": [asset.label for asset in scope.assets],
            "unmatchable": dict(scope.other_assets),
            "entries": [
                {
                    "endpoint": domain.identifier,
                    "type": domain.type_name,
                    "tier": domain.tier_name,
                    "description": domain.description,
                    "matchable": domain.kind is not None,
                }
                for domain in record.domains
            ],
        },
        "rules": {
            "version_id": record.rules.version_id if record.rules else None,
            "created_at": record.rules.created_iso if record.rules else None,
            "description": record.rules.description if record.rules else None,
            "safe_harbour": record.rules.safe_harbour if record.rules else None,
            "automated_tooling_per_second": (
                record.rules.requirements.automated_tooling if record.rules else None
            ),
            "user_agent": record.rules.requirements.user_agent if record.rules else None,
            "request_header": record.rules.requirements.request_header if record.rules else None,
            "intigriti_me": record.rules.requirements.intigriti_me if record.rules else None,
        },
        "profile": profile,
        "enforcement": {
            "gate": gate,
            "rate": {
                "per_second": rate.get("per_second"),
                "per_host_per_minute": (
                    rate.get("per_minute") if rate.get("source") == "profile" else None
                ),
                "source": rate.get("source"),
                "quote": rate.get("quote"),
                "default_per_host_per_minute": pipeline.DEFAULT_PER_HOST_PER_MINUTE,
            },
            "headers": {"set": headers, "problems": problems},
        },
    }
    return call.respond(result=result)


@app.route("/api/intigriti/activities", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_intigriti_activities():
    """Scope and rules-of-engagement changes, with the versions to re-fetch."""
    from engine import intigriti_api

    call = current_call()
    pat, _username = _require_intigriti_credentials()
    raw_since = (request.args.get("created_since") or "").strip()
    created_since = None
    if raw_since:
        try:
            created_since = int(raw_since)
        except ValueError:
            raise ApiDenied("invalid_request", "created_since must be a unix timestamp.", 400)
    try:
        result = intigriti_api.fetch_activities(pat, created_since=created_since)
    except intigriti_api.IntigritiError as exc:
        raise _intigriti_failure(exc)
    return call.respond(result=result)


@app.route("/api/intigriti/submission", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_intigriti_submission():
    """One finding, written as the submission Intigriti's form asks for.

    The draft is composed here rather than in the page, because the two things it
    has to be checked against - the program's own assets and the code of conduct -
    are facts the server already holds and the page must not be able to soften. A
    refusal comes back with its field, its reason and the rule it came from, so
    the page can show a hunter what to fix instead of a failure.

    Nothing is submitted: Intigriti's researcher API has no submission endpoint,
    so the draft is text for the web form.
    """
    from engine import intigriti_api, intigriti_conduct, intigriti_report

    call = current_call()
    body = _request_body()
    program_id = str(body.get("program_id") or body.get("program") or "").strip()
    if not program_id:
        raise ApiDenied("invalid_request",
                        "program_id is required: a submission is filed against a program's own "
                        "asset list.", 400, {"reason": "program_required"})
    finding = body.get("finding")
    if not isinstance(finding, dict):
        raise ApiDenied("invalid_request",
                        "finding is required: an object with the title, details, impact, CVSS "
                        "score and vector, the asset and the endpoint.", 400,
                        {"reason": "finding_required"})
    pat, username = _require_intigriti_credentials()
    try:
        record = intigriti_api.fetch_program(program_id, pat)
    except intigriti_api.IntigritiError as exc:
        raise _intigriti_failure(exc)
    inventory = intigriti_report.manifest_from_record(record, username=username)
    conduct = intigriti_conduct.verdict(_intigriti_attestation(body))
    composed = intigriti_report.compose(finding, inventory, conduct=conduct)
    return call.respond(result={
        "state": composed.get("state"),
        "problems": composed.get("problems") or [],
        "draft": composed.get("draft"),
        "asset_match": composed.get("asset_match"),
        "conduct": intigriti_conduct.record_for_run(conduct),
        "program": inventory.get("program"),
        "versions": inventory.get("versions"),
        "submission": "composed here; Intigriti's researcher API has no submission endpoint, so "
                      "this is text for the web form",
    })


@app.route("/api/intigriti/attestation", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_intigriti_attestation():
    """Record one attestation: the code of conduct once, or a program once.

    The answers are the operator's, and the record names the operator as this app
    can actually verify them - the holder of the key that made the request - and
    never a name it cannot check. The version covered is a digest of the material
    it was taken over, and the material is stored with it, so the digest can be
    recomputed offline long after the source is out of reach.
    """
    from engine import (attestations as attestation_model, intigriti_api,
                        intigriti_conduct, intigriti_profile)

    call = current_call()
    operator = str(getattr(call, "key_label", "") or "").strip()
    if not operator:
        raise ApiDenied("unauthorized",
                        "This request carries no verified operator identity.", 403,
                        {"reason": "operator_unknown"}, party=APP_GUARD)
    body = _request_body()
    layer = str(body.get("layer") or "").strip().lower()
    if layer not in attestation_model.LAYERS:
        raise ApiDenied("invalid_request", "layer must be platform or program.", 400,
                        {"reason": "layer_required"})
    answers = body.get("attestation") if isinstance(body.get("attestation"), dict) else body.get("answers")
    if not isinstance(answers, dict):
        raise ApiDenied("invalid_request", "answers is required: the code of conduct's answers.",
                        400, {"reason": "answers_required"})

    # An answer the code of conduct itself refuses is not an attestation, and
    # recording it would leave a record that says more than the answers do.
    conduct = intigriti_conduct.verdict(answers)
    if conduct.get("status") != intigriti_conduct.ALLOWED:
        raise ApiDenied(
            "invalid_request",
            str(conduct.get("message") or "These answers are not an attestation the code of "
                                          "conduct allows."),
            400, {"reason": conduct.get("reason")})

    program = str(body.get("program_id") or body.get("program") or "").strip()
    source = {"recorded_from": str(body.get("recorded_from") or "operator_panel")}
    if layer == attestation_model.PLATFORM:
        material = attestation_model.code_material()
        source.update({"source_url": (material.get("source") or {}).get("url"),
                       "source_retrieved": (material.get("source") or {}).get("retrieved")})
    else:
        if not program:
            raise ApiDenied("invalid_request",
                            "program is required: a program attestation names the program it covers.",
                            400, {"reason": "program_required"})
        pat, username = _require_intigriti_credentials()
        try:
            record = intigriti_api.fetch_program(program, pat)
        except intigriti_api.IntigritiError as exc:
            raise _intigriti_failure(exc)
        profile = intigriti_profile.build_profile(record, username=username)
        material = _intigriti_attestation_material(profile, record)
        source.update({"program_id": getattr(record, "program_id", program),
                       "handle": getattr(record, "handle", "")})

    api = attestation_model.Attestations()
    try:
        entry = api.record(operator=operator, layer=layer, answers=answers,
                           material=material, program=program or None, source=source)
    except attestation_model.StoreUnavailable as exc:
        raise ApiDenied("attestation_store_unavailable",
                        "The attestation store is down, so nothing was recorded: %s" % exc,
                        503, {"reason": "store_unavailable"}, party=APP_GUARD)
    return call.respond(result={
        "operator": entry["operator"],
        "layer": entry["layer"],
        "program": entry["program"],
        "version": entry["version"],
        "made_at": entry["made_at"],
        "source": entry["source"],
        "covers": (["the code of conduct this build carries"] if layer == attestation_model.PLATFORM
                   else ["the program's policy", "its automation rules", "its scope"]),
        "verified_as": "the holder of the key labelled %s attested, by possession of that key" % operator,
    })


@app.route("/api/intigriti/attestation", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_intigriti_attestation_standing():
    """Three facts about this key's own attestation for one program, and nothing else.

    Whether a run has stood on it, the version it was attested at, and when it
    was made. The answer carries no operator identity, no findings, no targets
    and no counts: an attestation's owner asking whether their run went through
    is not a window into what the run did.

    The scope is the key's own label, which is the operator an attestation is
    recorded under. There is no parameter for the operator, so a key cannot ask
    about another key's label, and a program this key never attested answers the
    same way as one no run has used.

    Every call leaves one usage entry (kind ``query``), so a question about an
    attestation is as visible on the admin surface as a run; a refusal leaves the
    entry the key gate already writes. Neither touches the admin secret.
    """
    from engine import attestations as attestation_model

    call = current_call()
    operator = str(getattr(call, "key_label", "") or "").strip()
    if not operator:
        raise ApiDenied("unauthorized",
                        "This request carries no verified operator identity.", 403,
                        {"reason": "operator_unknown"}, party=APP_GUARD)
    program = (request.args.get("program") or "").strip()
    if not program:
        raise ApiDenied("invalid_request",
                        "program is required: an attestation covers one program.", 400,
                        {"reason": "program_required"})
    try:
        answer = attestation_model.Attestations().standing(operator=operator,
                                                           program=program)
    except attestation_model.StoreUnavailable as exc:
        raise ApiDenied("attestation_store_unavailable",
                        "The attestation store is down, so nothing can be answered: %s" % exc,
                        503, {"reason": "store_unavailable"}, party=APP_GUARD)
    usage_book().record(
        kind="query", label=operator, caller_id=getattr(call, "caller_id", None),
        route=request.endpoint, target=program,
        outcome=("attested_run" if answer["ran"]
                 else "attested_not_run" if answer["version"] else "not_attested"),
        http_status=200, scan_id=call.scan_id,
    )
    call.fields["usage_recorded"] = True
    return call.respond(result=answer)


@app.route("/api/intigriti/check", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_intigriti_check():
    """Ask Intigriti whether this token is real.

    A 200 with ok true means it authenticated, and says which of the two
    documented schemes the API accepted. A 502 means the check could not run,
    which the panel shows as "could not check" rather than a bad token. The
    token is never stored, logged or echoed.
    """
    from engine import intigriti_api

    call = current_call()
    pat, _username = _require_intigriti_credentials()
    try:
        result = intigriti_api.check_token(pat)
    except intigriti_api.IntigritiCredentialsRejected as exc:
        return call.respond(
            result={"ok": False, "reason": "credentials_rejected", "message": str(exc)}
        )
    except intigriti_api.IntigritiError as exc:
        raise _intigriti_failure(exc)
    return call.respond(result=result)


@app.route("/api/bugcrowd/engagements", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_bugcrowd_engagements():
    """The engagements this Bugcrowd account can take part in.

    One read of the documented list call, mapped defensively: the engagement's
    own attributes are passed on as they arrived, so a field this build does not
    know is still visible rather than dropped.
    """
    from engine import bugcrowd_api

    call = current_call()
    token, platform = _require_bugcrowd_credentials()
    try:
        result = bugcrowd_api.fetch_engagements(token, platform=platform, limit=0)
    except bugcrowd_api.BugcrowdError as exc:
        raise _bugcrowd_failure(exc)
    return call.respond(result=dict(result, platform=bugcrowd_api.platform_of(platform)))


@app.route("/api/bugcrowd/engagements/<engagement_id>", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_bugcrowd_engagement(engagement_id: str):
    """One engagement: its scope, its brief, and what they enforce.

    The gate, the rate and the stop conditions in this response are the ones a
    scan would run under, read by the same functions the pipeline uses, so the
    panel can show an engagement's posture before anything is sent.
    """
    from engine import bugcrowd_api, bugcrowd_conduct, bugcrowd_profile, bugcrowd_vrt, pipeline

    call = current_call()
    handle = (request.args.get("handle") or "").strip() or None
    _engagement, scope, brief, profile, scope_object = _bugcrowd_bundle(
        {"program_id": engagement_id, "handle": handle}, engagement_id)
    gate = pipeline.gate_for(profile, handle=handle,
                             attestation=_bugcrowd_attestation(_json_body()))
    rate = pipeline.rate_for(profile, None)
    result = {
        "source": "bugcrowd",
        "platform": bugcrowd_api.platform_of(
            (request.headers.get("X-Bugcrowd-Platform") or "us")),
        "engagement": (profile.get("bugcrowd") or {}),
        "scope": {
            "vrt_version": scope.get("vrt_version"),
            "vrt_version_note": bugcrowd_vrt.version_note(scope.get("vrt_version")),
            "last_updated_at": scope.get("last_updated_at"),
            "counts": scope.get("counts"),
            "in_scope": scope.get("in_scope"),
            "out_of_scope": scope.get("out_of_scope"),
            "vrt_exclusions": scope.get("vrt_exclusions"),
            "matchable": [asset.label for asset in scope_object.assets],
            "unmatchable": dict(scope_object.other_assets),
        },
        "brief": {
            "version_id": brief.get("version_id"),
            "published_at": brief.get("published_at"),
            "safe_harbor_status": brief.get("safe_harbor_status"),
            "collaboration_enabled": brief.get("collaboration_enabled"),
            "disclosure": brief.get("disclosure"),
            "reward_range": brief.get("reward_range"),
            "resources": brief.get("resources") or [],
        },
        "profile": profile,
        "enforcement": {
            "gate": gate,
            "rate": {
                "per_second": rate.get("per_second"),
                "per_host_per_minute": rate.get("per_minute"),
                "source": rate.get("source"),
                "quote": rate.get("quote"),
                "default_per_host_per_minute": pipeline.DEFAULT_PER_HOST_PER_MINUTE,
            },
            "stop_conditions": bugcrowd_conduct.stop_conditions(profile=profile),
            "questions": [
                {"id": item.get("id"), "question": item.get("question")}
                for item in bugcrowd_conduct.questions()
            ],
        },
    }
    return call.respond(result=result)


@app.route("/api/bugcrowd/submissions", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_bugcrowd_submissions():
    """This account's own submissions, with the state and severity filters.

    The severity values are the platform's own enum, and the VRT id of a
    submission is the one field that shows which entry the platform accepted,
    which is why a single submission is the interesting read.
    """
    from engine import bugcrowd_api

    call = current_call()
    token, platform = _require_bugcrowd_credentials()
    state = (request.args.get("state") or "").strip() or None
    severity = (request.args.get("severity") or "").strip() or None
    engagement_id = (request.args.get("engagement_id") or "").strip() or None
    try:
        limit = int(request.args.get("limit") or 20)
        offset = int(request.args.get("offset") or 0)
    except ValueError:
        raise ApiDenied("invalid_request", "limit and offset must be integers.", 400,
                        {"reason": "invalid_limit"})
    try:
        result = bugcrowd_api.fetch_submissions(
            token, platform=platform, state=state, severity=severity,
            engagement_id=engagement_id, limit=limit, offset=offset,
        )
    except bugcrowd_api.BugcrowdError as exc:
        raise _bugcrowd_failure(exc)
    # The platform's severity is a VRT priority (`p3_moderate`), not this app's
    # vocabulary, and the response layer rewrites any field called `severity` into
    # critical/high/medium/low/info - which would turn every Bugcrowd severity into
    # "unknown". So the platform's own value travels under a name that says whose
    # it is, and the priority number is read out of it beside it.
    rows = []
    for row in result.get("submissions") or []:
        item = {key: value for key, value in row.items() if key != "severity"}
        item["platform_severity"] = row.get("severity")
        item["priority"] = _bugcrowd_priority(row.get("severity"))
        rows.append(item)
    return call.respond(result=dict(result, submissions=rows))


@app.route("/api/bugcrowd/submissions/<submission_id>", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_bugcrowd_submission(submission_id: str):
    """One submission, including the VRT entry the platform holds for it."""
    from engine import bugcrowd_api

    call = current_call()
    token, platform = _require_bugcrowd_credentials()
    try:
        result = bugcrowd_api.fetch_submission(submission_id, token, platform=platform)
    except bugcrowd_api.BugcrowdError as exc:
        raise _bugcrowd_failure(exc)
    # Same reason as the list: `severity` is the app's word, and this platform's
    # value is a VRT priority. It is carried under its own name, with the number
    # read out of it, so a panel shows what Bugcrowd actually holds.
    platform_severity = result.get("severity")
    result = {key: value for key, value in result.items() if key != "severity"}
    result["platform_severity"] = platform_severity
    result["priority"] = _bugcrowd_priority(platform_severity)
    return call.respond(result=result)


@app.route("/api/bugcrowd/vrt", methods=["GET"])
@open_route()
def api_bugcrowd_vrt():
    """The taxonomy this build maps into, its counts, and a search over it.

    No token: the taxonomy is published. The counts are computed from the
    vendored file, so a page that says how many entries there are is reading the
    file rather than remembering a number.
    """
    from engine import bugcrowd_report, bugcrowd_vrt

    call = current_call()
    term = (request.args.get("q") or "").strip()
    wanted = (request.args.get("id") or "").strip()
    result = {
        "counts": bugcrowd_vrt.counts(),
        "class_map": {
            "taxonomy_version": (bugcrowd_report.class_map().get("taxonomy_version")),
            "classes": {
                key: {"state": row.get("state"), "vrt_id": row.get("vrt_id")}
                for key, row in (bugcrowd_report.class_map().get("classes") or {}).items()
            },
        },
    }
    if term:
        result["search"] = bugcrowd_vrt.search(term, 10)
    if wanted:
        found = bugcrowd_vrt.resolve(wanted)
        result["entry"] = bugcrowd_vrt.describe(found.get("entry")) if found.get("found") else None
        result["resolution"] = {"found": found.get("found"), "reason": found.get("reason")}
    return call.respond(result=result)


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


def _policy_from_run(run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The policy a kept run stood on, and where it was read.

    A run keeps a hash and a date; the text itself is kept once in the history
    document, so this asks the document for it.
    """
    if not isinstance(run, dict):
        return None
    ref = run.get("policy")
    if isinstance(ref, str) and ref.strip():
        return {"text": ref, "source": None, "read_at": None}
    if isinstance(ref, dict):
        try:
            found = history_book().policy_for(run)
        except (history.HistoryError, ApiDenied):
            found = None
        text = (found or {}).get("text")
        if isinstance(text, str) and text.strip():
            return {"text": text, "source": (found or {}).get("source"),
                    "read_at": (found or {}).get("read_at")}
    scope = run.get("scope")
    if isinstance(scope, dict):
        for key in ("policy", "policy_text"):
            text = scope.get(key)
            if isinstance(text, str) and text.strip():
                return {"text": text, "source": "scope", "read_at": None}
    return None


def _policy_from_engagement(program: Optional[str]) -> Optional[str]:
    """The policy text an engagement carries, if it carries one."""
    if not program:
        return None
    try:
        engagement = engagements.get(program)
    except Exception:  # noqa: BLE001 - no stored engagement is not an error here
        return None
    if engagement is None:
        return None
    candidates = [getattr(engagement, "policy", None)]
    try:
        candidates.append((engagement.as_record() or {}).get("policy"))
    except Exception:  # noqa: BLE001 - a malformed record is simply no policy
        pass
    for text in candidates:
        if isinstance(text, str) and text.strip():
            return text
    return None


def _policy_words(text: str) -> str:
    return " ".join(str(text or "").split()).lower()


def _resolve_policy(call, body: Dict[str, Any], run: Optional[Dict[str, Any]],
                    lookup: Any = None) -> tuple:
    """Which policy text the prohibition check rests on, and where it came from.

    A validation that decides a program prohibits something must not rest on
    text the caller typed in this call when the run already stood on a policy.
    So the stored text wins: the run record first, then the engagement, then the
    program's own live text, which is what the run gate read. Only when none of
    those exist does the body's copy get used, and then it is marked as such.
    """
    program = call.authorization.program if call.authorization else None
    body_policy = body.get("policy")
    body_policy = body_policy if isinstance(body_policy, str) and body_policy.strip() else None

    kept = _policy_from_run(run)
    if kept:
        stored, source, read_at = kept["text"], "run", kept.get("read_at")
    else:
        stored, source, read_at = _policy_from_engagement(program), "engagement", None
    if not stored:
        stored, source, read_at = _scope_policy(lookup, program), "program", None
    if stored:
        note = None
        if body_policy and _policy_words(body_policy) != _policy_words(stored):
            note = ("The request also carried policy text that differs from the %s "
                    "copy; the %s copy was used." % (source, source))
        return stored, source, note, read_at
    if body_policy:
        return body_policy, "request", (
            "No policy text was stored for this run or its program, so the "
            "prohibition check rested on the text in this request."), None
    return None, "none", None, None


def _validation_headers(call, body: Dict[str, Any]) -> Tuple[Dict[str, str], str]:
    """The headers the program requires on every request, for the re-issue.

    A program can require a header or a user agent on every request it receives.
    Re-issuing a finding without it sends the program something it asked not to
    receive, and its refusal would then be read as the finding being gone. Where
    no header can be formed, the summary says so rather than implying one was
    sent.
    """
    given = body.get("headers")
    if isinstance(given, dict) and given:
        return ({str(name): str(value) for name, value in given.items()
                 if str(name or "").strip()}, "request")
    program = call.authorization.program if call.authorization else None
    if not program:
        return {}, "no_program"
    try:
        profile, _record = _program_profile(body, program)
    except ApiDenied:
        return {}, "unavailable"
    if not profile:
        record = program_profiles.identification_record(program)
        if record is None:
            return {}, "no_profile"
        block = program_profiles.required_headers(
            None, handle=_hackerone_handle(body), program=program)
        return dict(block.get("headers") or {}), "program"
    gate = pipeline.gate_for(profile, handle=_hackerone_handle(body))
    headers = dict(gate.get("required_headers") or {})
    return headers, "program"


def _validate(call, body: Dict[str, Any], findings: List[Dict[str, Any]],
              target: str, run: Optional[Dict[str, Any]] = None,
              lookup: Any = None, rate_seconds: Optional[float] = None,
              max_requests: Optional[int] = None,
              stage: str = "endpoint") -> Dict[str, Any]:
    """Re-issue what each finding recorded, under the program's rules.

    The gate has already authorised the target before this is reached: nothing
    here sends a request the caller was not allowed to make.

    `rate_seconds` and `max_requests` exist for the run's own stage, which has a
    rate and a request budget of its own to stay inside. Called from the endpoint
    they come from the request, exactly as before.
    """
    program = call.authorization.program if call.authorization else None
    # The program profile decides whether re-issuing is allowed at all. The
    # policy text comes from the run or the engagement when either kept one,
    # because a permissive string in this request must not be what the record
    # shows the check ran against.
    policy, policy_source, policy_note, policy_read_at = _resolve_policy(
        call, body, run, lookup)
    headers, headers_source = _validation_headers(call, body)
    if rate_seconds is None:
        rate_seconds = float(body.get("rate_seconds") or validation.DEFAULT_RATE_SECONDS)
    if max_requests is None:
        max_requests = int(body.get("max_requests") or validation.DEFAULT_MAX_REQUESTS)
    validated, summary = validation.validate_findings(
        findings,
        policy=policy,
        handle=program,
        rate_seconds=float(rate_seconds),
        max_requests=int(max_requests),
        headers=headers,
        # The same consent the run itself needed: a program whose posture was never
        # read sends nothing unless the operator said so, and the summary records
        # which of the two it was.
        allow_unstated=_allow_attested(body),
    )
    summary["summary"] = validation.summary_line(summary)
    summary["stage"] = stage
    summary["posture_override_source"] = "request" if summary.get("posture_override") else None
    summary["policy_source"] = policy_source
    summary["headers_source"] = headers_source
    if policy_read_at:
        summary["policy_read_at"] = policy_read_at
    if policy_note:
        summary["policy_note"] = policy_note
    return {"findings": validated, "validation": summary}


def _validation_stage(call, body: Dict[str, Any], findings: List[Dict[str, Any]],
                      target: Optional[str]) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Give every finding that leaves a run a state, before the run closes.

    The same gate the endpoint calls, moved to where the run is still open. It is
    the run's own stage rather than a later reader's step because re-issuing a
    finding puts a request on the target: that request has to sit under the scope,
    the rate and the policy gate the run itself was authorised under, and a
    request sent from a display step has none of them.

    A run with no target has no scope entry and no request to re-issue, so it is
    left as it was: a local file is not a finding a request can confirm. A stage
    that fails costs the run nothing - the findings keep their states absent
    rather than the run losing its result.
    """
    items = [item for item in findings or [] if isinstance(item, dict)]
    if not items or not target:
        return list(findings or []), None
    try:
        result = _validate(call, body, items, target, stage="run")
    except Exception as exc:  # noqa: BLE001 - a stage failure is not a run failure
        return list(findings or []), {
            "stage": "run",
            "state": "failed",
            "total": len(items),
            "validated": 0,
            "not_validated": 0,
            "could_not_validate": len(items),
            "summary": (
                "The validation stage could not run (%s: %s), so these findings carry "
                "no state and none of them is submittable." % (type(exc).__name__, exc)
            ),
        }
    return result["findings"], result["validation"]


@app.route("/api/sessions", methods=["GET", "POST", "DELETE"])
@tool_route(engagements, keys, access, costly=False)
def api_sessions():
    """The sessions this deployment holds: labels here, material never.

    DELETE takes the label as a query parameter rather than a path segment. A
    label may contain spaces, and a proxy that passes a path through without
    decoding it hands the route "session%20key%20check", which is not a label
    the store has ever held: the row stayed listed and the answer said it was
    not there. A query parameter is decoded by the same machinery that decodes
    every other parameter here.
    """
    call = current_call()
    store = _session_store()
    if request.method == "DELETE":
        label = (request.args.get("label") or "").strip()
        if not label:
            raise ApiDenied(
                "invalid_request",
                "Deleting a session needs ?label=<the label as it is listed>.",
                400,
                {"reason": "label_required"},
            )
        return _delete_session(call, store, label)
    if request.method == "GET":
        program = (request.args.get("program") or "").strip() or None
        try:
            rows = store.list(program=program, owner=_owner_of(call))
        except sessions.SessionError as exc:
            raise _session_failure(exc)
        return call.respond(result={"sessions": rows, "sealed": True})
    body = _json_body()
    payload = {
        "label": body.get("label"),
        "program": body.get("program"),
        "host": body.get("host"),
        "cookies": body.get("cookies") or {},
        "headers": body.get("headers") or {},
        "account_owned": bool(body.get("account_owned")),
    }
    try:
        # The proof is observed here, not accepted from the caller: the page is
        # fetched with the material, and once without it, before anything is
        # sealed. A caller that asserts "this is authenticated" stores nothing.
        proof = sessions.prove_material(payload, body.get("verify"))
        saved = store.save(payload, verified=proof, owner=_owner_of(call))
    except sessions.SessionError as exc:
        raise _session_failure(exc)
    # What comes back is the label and where it is bound, never the material.
    return call.respond(result={"session": saved})


@app.route("/api/sessions/<path:label>", methods=["DELETE"])
@tool_route(engagements, keys, access, costly=False)
def api_session_delete(label: str):
    """The path form, kept for anything that already calls it.

    A path segment arrives decoded on most servers and encoded on some. When the
    label as given is not stored, the percent-decoded form is tried before
    answering, so a proxy that did not decode cannot make a real row undeletable.
    """
    call = current_call()
    store = _session_store()
    return _delete_session(call, store, label)


def _delete_session(call, store, label: str):
    """Delete one session by label, or say what was looked for and what to do."""
    from urllib.parse import unquote

    tried = [label]
    decoded = unquote(label)
    if decoded != label:
        tried.append(decoded)
    for candidate in tried:
        try:
            removed = store.delete(candidate, owner=_owner_of(call))
        except sessions.SessionError as exc:
            raise _session_failure(exc)
        if removed:
            return call.respond(result={"deleted": True, "label": candidate})
    raise ApiDenied(
        "not_found",
        "No session called %r is stored here. If it is listed, it was saved under a "
        "slightly different label; if it is not, another tab already deleted it."
        % (tried[-1],),
        404,
        {"label": tried[-1], "tried": tried},
    )


@app.route("/api/artefacts", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_artefact_upload():
    """Receive an artefact: hash it, store it, and do nothing else with it.

    The bytes are never parsed here. Identity extraction is a separate request
    (`POST /api/artefacts/<id>/identity`), which reads the stored copy under its
    own caps. That separation is the whole point of the route: the request that
    accepts untrusted bytes does not also hand them to a parser.
    """
    call = current_call()
    upload = request.files.get("file")
    if upload is None:
        raise ApiDenied(
            "file_required",
            "Send the artefact as the multipart field 'file', with 'provenance' set to one of %s."
            % (", ".join(artefacts.PROVENANCES),),
            400,
            {"reason": "file_required"},
        )
    data = upload.read(artefacts.MAX_ARTEFACT_BYTES + 1)
    try:
        record = artefacts.receive(
            data,
            provenance=(request.form.get("provenance") or "").strip(),
            source_reference=(request.form.get("source_reference") or "").strip() or None,
            filename=upload.filename,
            declared_type=(request.form.get("declared_type") or "").strip() or None,
            provider=artefact_storage(),
            owner=_owner_of(call),
        )
    except artefacts.ArtefactError as exc:
        raise ApiDenied(exc.code, exc.message, exc.http_status, {"reason": exc.code})
    _artefact_book().add(record)
    return call.respond(result={"artefact": record})


@app.route("/api/artefacts/<artefact_id>/identity", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_artefact_identity(artefact_id: str):
    """Read the stored copy's identity, under caps, as its own step.

    A parser refusal is `cannot_determine` with a reason, never a rejected
    upload: the artefact is already in quarantine and the record stays honest
    about what is known about it.
    """
    call = current_call()
    record = _artefact_for(call, artefact_id)
    body = request.get_json(silent=True) or {}
    proof = body.get("signing_proof")
    if proof is not None and not isinstance(proof, dict):
        raise ApiDenied(
            "proof_malformed",
            "signing_proof has to be the verifier's proof object, not %s." % type(proof).__name__,
            400,
        )
    result = identity.extract(record, provider=artefact_storage(), proof=proof)
    update = {"identity": result}
    if proof is not None:
        # The proof is evidence, so it is kept beside the identity it produced:
        # a reader can see what the verifier said, not only what Arsenal made of it.
        update["signing_proof"] = proof
    _artefact_book().update(artefact_id, update)
    return call.respond(result={"artefact_id": artefact_id, "identity": result})


@app.route("/api/artefacts/<artefact_id>/bind", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_artefact_bind(artefact_id: str):
    """Decide whether this artefact may reach an environment for this program.

    The verdict is returned here and checked by the provisioning step, before
    anything runs. A refusal after execution is not a refusal.
    """
    call = current_call()
    body = _json_body()
    record = _artefact_for(call, artefact_id)
    reference = {
        "package": (body.get("package") or "").strip() or None,
        "signing_certificate_sha256": (body.get("signing_certificate_sha256") or "").strip() or None,
        "source": (body.get("reference_source") or "").strip() or None,
    }
    verdict = binding.bind(
        record,
        record.get("identity"),
        reference,
        allow_unverified=bool(body.get("allow_unverified")),
    )
    _artefact_book().update(artefact_id, {"binding": verdict})
    payload = {"artefact_id": artefact_id, "binding": verdict}
    sentence = binding.bundle_sentence(verdict)
    if sentence:
        payload["bundle_sentence"] = sentence
    return call.respond(result=payload)


@app.route("/api/artefacts/<artefact_id>/fetch", methods=["POST"])
@tool_route(engagements, keys, access, costly=False)
def api_artefact_fetch(artefact_id: str):
    """Issue the short-lived signed URL the execution host fetches the bytes from."""
    call = current_call()
    record = _artefact_for(call, artefact_id)
    try:
        issued = artefacts.signed_fetch(record, area=artefacts.QUARANTINE)
    except artefacts.ArtefactError as exc:
        raise ApiDenied(exc.code, exc.message, exc.http_status, {"reason": exc.code})
    return call.respond(result=issued)


@app.route("/api/artefacts/<artefact_id>/content", methods=["GET"])
@open_route()
def api_artefact_content(artefact_id: str):
    """Hand back the stored bytes to a holder of a valid, unexpired token.

    This route takes no key: the token is the credential, it names this artefact
    and its hash, and it expires. A key here would have to travel to the
    execution host, which is the thing the signed fetch exists to avoid.
    """
    record = _artefact(artefact_id)
    try:
        expires = int(request.args.get("expires", ""))
    except (TypeError, ValueError):
        raise ApiDenied("fetch_denied", "The fetch URL is missing its expiry.", 403)
    try:
        artefacts.verify_fetch(record, request.args.get("token", ""), expires,
                               area=artefacts.QUARANTINE)
        data = artefacts.fetch_verified(artefact_storage(), record, area=artefacts.QUARANTINE)
    except artefacts.ArtefactError as exc:
        raise ApiDenied(exc.code, exc.message, exc.http_status, {"reason": exc.code})
    return send_file(io.BytesIO(data), mimetype="application/octet-stream",
                     as_attachment=True, download_name=record.get("filename") or record["artefact_id"])


@app.route("/api/validate/findings", methods=["POST"])
@tool_route(engagements, keys, access, costly=True)
def api_validate_findings():
    call = current_call()
    body = _json_body()
    target = str(body.get("target") or "").strip()
    findings = body.get("findings")
    if not isinstance(findings, list) or not findings:
        raise ApiDenied("invalid_request", "findings must be a non-empty list.", 400)
    if target:
        program = _require_program(body, [target])
        strict = _scope_mode(body) == "program"
        lookup, source = _scope_lookup(body, program)
        call.authorize(program, target, _declared_entry(body), lookup,
                       _allow_attested(body), strict, source=source)
    else:
        lookup = None
    if target:
        call.fields["policy_gate"] = _policy_gate_or_deny(
            body, program, lookup, _allow_attested(body), program_rules.CLASS_AUTOMATED)
        call.fields["step_policy"] = _record_step(_step_reading(
            body=body, program=program, scope=_program_scope(lookup, program),
            kind=step_policy.STEP_REQUEST, target=target,
            label="Validation: re-issue against %s" % target,
            allow_attested=_allow_attested(body)), owner=_owner_of(call))
    result = _validate(call, body, [item for item in findings if isinstance(item, dict)],
                       target, lookup=lookup)
    if (call.fields or {}).get("step_policy"):
        result["step_policy"] = dict(call.fields["step_policy"])
    return call.respond(result=result)


@app.route("/api/validate/run/<run_id>", methods=["POST"])
@tool_route(engagements, keys, access, costly=True)
def api_validate_run(run_id: str):
    call = current_call()
    body = _json_body()
    book = history_book()
    run = book.run(run_id, owner=_owner_of(call))
    if run is None:
        raise ApiDenied("not_found", "No run with that id is kept.", 404, {"run_id": run_id})
    target = str(run.get("target") or "").strip()
    program = run.get("program")
    if target:
        strict = _scope_mode(body) == "program"
        lookup, source = _scope_lookup(body, program)
        call.authorize(program, target, _declared_entry(body), lookup,
                       _allow_attested(body), strict, source=source)
    else:
        lookup = None
    # A validation re-issues requests, so it is a step, and a step on this program
    # passes the same gate every other door passes. This route authorised the scope
    # and never read the automation sentence, which made the re-issue the one door
    # a program that forbids scanners was still reachable through.
    if target:
        call.fields["policy_gate"] = _policy_gate_or_deny(
            body, program, lookup, _allow_attested(body), program_rules.CLASS_AUTOMATED)
        call.fields["step_policy"] = _record_step(_step_reading(
            body=body, program=program, scope=_program_scope(lookup, program),
            kind=step_policy.STEP_REQUEST, target=target,
            label="Validation: re-issue against %s" % target,
            allow_attested=_allow_attested(body)), owner=_owner_of(call))
    result = _validate(call, body, run.get("findings") or [], target, run=run, lookup=lookup)
    if (call.fields or {}).get("step_policy"):
        result["step_policy"] = dict(call.fields["step_policy"])
    # The kept run carries the states, so the next export and the diff agree.
    updated = dict(run, findings=result["findings"],
                   counts=history.counts(result["findings"]),
                   validation=result["validation"])
    book.replace(updated)
    return call.respond(result={"run_id": run_id, **result})


@app.route("/api/history", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_history():
    call = current_call()
    program = (request.args.get("program") or "").strip() or None
    book = history_book()
    owner = _owner_of(call)
    return call.respond(
        result={
            "program": program,
            "targets": book.targets(program, owner=owner),
            "storage": book.storage(),
            # Whose history this is. A caller sees its own runs; the admin view
            # sees every caller's, and says so rather than looking identical.
            "scope": ("every caller's runs (admin view)" if owner is None
                      else "this key's runs: %s" % owner["label"]),
        }
    )


@app.route("/api/history/target", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_history_target():
    call = current_call()
    target = (request.args.get("target") or "").strip()
    if not target:
        raise ApiDenied("invalid_request", "target is required.", 400)
    program = (request.args.get("program") or "").strip() or None
    book = history_book()
    owner = _owner_of(call)
    latest = book.latest_with_diff(program, target, owner=owner)
    runs = book.runs(program=program, target=target, limit=20, owner=owner)
    return call.respond(
        result={
            "target": target,
            "program": program,
            "run": latest["run"],
            "previous": latest["previous"],
            "diff": latest["diff"],
            "history": [
                {"run_id": row.get("run_id"), "at": row.get("at"),
                 "route": row.get("route"), "counts": row.get("counts")}
                for row in runs
            ],
        }
    )


def _present_class_context(run: Dict[str, Any]) -> Dict[str, Any]:
    """Every stored class decision, read through the current mapping.

    A record written before 2026-12-23 says `suppressed`, and nothing ever
    filtered a finding by class. Reading it back unchanged would keep that claim
    alive in the history view and in the export, so the decision is mapped here
    and marked as a legacy record with the warning that goes with it.
    """
    if not isinstance(run, dict):
        return run
    context = run.get("context")
    if not isinstance(context, list):
        return run
    from engine import class_filter

    mapped = []
    for entry in context:
        if isinstance(entry, dict) and entry.get("kind") == "class_filter":
            entry = dict(entry, kind="class_filter")
            presented = class_filter.present({k: v for k, v in entry.items()
                                              if k != "kind"})
            entry = dict(presented, kind="class_filter")
        mapped.append(entry)
    return dict(run, context=mapped)


@app.route("/api/history/run/<run_id>", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_history_run(run_id: str):
    call = current_call()
    run = history_book().run(run_id, owner=_owner_of(call))
    if run is None:
        raise ApiDenied("not_found", "No run with that id is kept.", 404,
                        {"run_id": run_id})
    return call.respond(result={"run": _present_class_context(run)})


@app.route("/api/history/run/<run_id>/export", methods=["GET"])
@tool_route(engagements, keys, access, costly=False)
def api_history_export(run_id: str):
    call = current_call()
    run = history_book().run(run_id, owner=_owner_of(call))
    if run is None:
        raise ApiDenied("not_found", "No run with that id is kept.", 404,
                        {"run_id": run_id})
    document = history.export_markdown(run)
    response = call.respond(
        result={"run_id": run_id, "format": "markdown", "document": document}
    )
    if request.args.get("download"):
        return current_app.response_class(
            document, mimetype="text/markdown",
            headers={"Content-Disposition": "attachment; filename=\"%s.md\"" % run_id},
        )
    return response


_STARTUP = {"reconciled": False, "result": None}


def reconcile_orphaned_runs(*, force: bool = False) -> Dict[str, Any]:
    """Close runs whose process is gone, once, before the first request is served.

    A run is written as `running` when it starts, so a process that dies leaves
    the record open. This closes those runs as `run_died` - a statement about our
    infrastructure, not a verdict about the target - and it runs once, because a
    second pass has nothing to find. It is idempotent by that construction: a run
    already closed is not `running` any more, so two processes starting together
    both write the same terminal state rather than two different ones.

    It never fails the startup. A fresh deployment has no runs, and an unreadable
    store should leave the app serving with the problem visible rather than
    refusing to start.
    """
    if _STARTUP["reconciled"] and not force:
        return _STARTUP["result"]
    outcome: Dict[str, Any] = {"closed": 0, "run_ids": [], "error": None}
    try:
        closed = history_book().reconcile(now=_now_iso(), stale_seconds=0)
        outcome["closed"] = len(closed)
        outcome["run_ids"] = [row.get("run_id") for row in closed]
    except Exception as exc:  # noqa: BLE001 - startup must survive an unreadable store
        outcome["error"] = str(exc)
        try:
            app.logger.warning("run reconciliation could not run: %s", exc)
        except Exception:  # noqa: BLE001 - logging must not be the thing that fails
            pass
    _STARTUP.update(reconciled=True, result=outcome)
    return outcome


@app.before_request
def _reconcile_before_the_first_request():
    """The startup hook: reconciliation runs before any view does, exactly once.

    Flask has no first-request hook in this version, and reconciling at import
    time would run against whichever store happened to be configured then rather
    than the one the app is about to use. This runs before the first request is
    served and never again, and the guard is what makes it once.
    """
    if not _STARTUP["reconciled"]:
        reconcile_orphaned_runs()


@app.after_request
def _decorate_workflow_response(response):
    """Give the workflow's result the same summary and two output blocks.

    The workflow route belongs to another workstream, so this adds the fields
    its response is missing rather than editing the function: the three surfaces
    then read the same way, which is the point of the summary and the collapsed
    output.
    """
    if request.path != "/api/workflow/recon" or not response.is_json:
        return response
    try:
        payload = json.loads(response.get_data(as_text=True))
    except (ValueError, UnicodeDecodeError):
        return response
    result = payload.get("result") if isinstance(payload, dict) else None
    if isinstance(result, dict) and "summary" not in result:
        _decorate_result(result, "the workflow")
        payload["result"] = result
        response.set_data(json.dumps(payload))
        response.headers["Content-Length"] = str(len(response.get_data()))
    return response


@app.route("/api/health")
@open_route()
def api_health():
    call = current_call()
    return call.respond(
        result={
            "config": public_config_summary(engagements(), keys()),
            "access": access().summary(),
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


@app.route("/api/counts")
@open_route()
def api_counts():
    """Every count the project states, computed from the rows it is about.

    The panel, the README and the docs read their numbers from `engine/tally.py`; this
    route serves the same table, so a page cannot hold a second copy that drifts.
    """
    call = current_call()
    table = tally_module.counts()
    return call.respond(
        result={
            "counts": [
                {"name": name, "value": table[name]["value"],
                 "predicate": table[name]["predicate"], "source": table[name]["source"]}
                for name in tally_module.NAMES
            ],
            "decompositions": tally_module.decompositions(table),
            "document": "docs/NUMBERS.md",
        }
    )


# ---------------------------------------------------------------- access
def _address_hash() -> str:
    """A short hash of the caller's address: enough to group requests, never the address."""
    return hashlib.sha256(client_ip().encode("utf-8")).hexdigest()[:16]


def _access_denied(exc: AccessError) -> ApiDenied:
    detail = dict(getattr(exc, "detail", None) or {})
    if exc.reason:
        detail.setdefault("reason", exc.reason)
    headers = {}
    wait = detail.get("retry_after_seconds")
    if isinstance(wait, int) and wait > 0:
        headers["Retry-After"] = str(wait)
    return ApiDenied(
        exc.code,
        exc.message,
        exc.http_status,
        detail or None,
        headers or None,
        party=exc.party,
    )


# ---------------------------------------------------------------- pilot helpers
def pilot_book():
    """Where the pilot requests are recorded, overridable in app.config for tests."""
    return current_app.config.get("ARSENAL_PILOT_BOOK") or pilot_module.book_from_env()


def _prefers_html() -> bool:
    """A browser form post gets a page; an API client gets the envelope."""
    if _wants_json():
        return False
    return request.accept_mimetypes["text/html"] >= request.accept_mimetypes["application/json"]


@app.route("/request-access")
def request_access_page():
    """The public form. It issues nothing: it writes a request and stops."""
    return render_template("request_access.html")


@app.route("/api/access/request", methods=["POST"])
@form_route()
def api_access_request():
    """Record an access request. No key, no caller, no scan can come of it."""
    call = current_call()
    body = _json_body()
    try:
        result = access().submit_request(
            body.get("name"), body.get("email"), body.get("use_case"), _address_hash()
        )
    except AccessError as exc:
        raise _access_denied(exc)
    # Stored first, announced after, and the announcement cannot change the answer:
    # a request that was recorded is a received request whether or not the mail left.
    # The state it leaves behind is on the request, and /admin offers the retry.
    record = result.get("request")
    if record:
        try:
            access_notifications.notify(
                access(), record,
                notifier=current_app.config.get("ARSENAL_ACCESS_NOTIFIER"))
        except Exception:  # noqa: BLE001 - the visitor is never told about the mail
            pass
    return call.respond(result={"received": True}, headers=NO_STORE)


PILOT_FORMS = {
    "individual": "pilot_individual.html",
    "team": "pilot_team.html",
    "company": "pilot_company.html",
}
PILOT_AUDIENCES = tuple(PILOT_FORMS)

PILOT_FORM_FIELDS = ("name", "company", "practice", "organisation", "team", "role",
                     "readers", "approver", "billing", "builds", "email", "reason", "program",
                     "package_name", "authorisation_basis", "authorisation_detail",
                     "needed_by", "note", "idempotency_key")


def _render_pilot(values=None, error: Optional[str] = None, status: int = 200,
                  error_field: str = "", audience: str = pilot_module.DEFAULT_AUDIENCE):
    """One of the three forms, with a refusal rendered beside the field it is about.

    The template is chosen from the audience and the audience is passed to the record from the
    same value, so the form a visitor filled in and the audience written down are one fact
    read once, not a field the page asked them to confirm.

    The idempotency key is made here, once, and travels with the submission: a resend after a
    timeout resolves to the request that already exists instead of making a second one.
    """
    if audience not in PILOT_FORMS:
        audience = pilot_module.DEFAULT_AUDIENCE
    return render_template(
        PILOT_FORMS[audience],
        audience=audience,
        audience_label=pilot_module.AUDIENCE_LABELS.get(audience),
        audiences=pilot_module.AUDIENCES,
        builds=pilot_module.BUILDS,
        idempotency_key=secrets.token_hex(16),
        max_claims=pilot_module.MAX_CLAIMS,
        evidence_kinds=pilot_module.EVIDENCE_KINDS,
        bases=pilot_module.AUTHORISATION_BASES,
        values=values or {},
        error=error,
        error_field=error_field,
    ), status


@app.route("/pilot")
def pilot_page():
    """The three doors. Who is asking decides which form is the short one."""
    return render_template("pilot_choose.html", audiences=pilot_module.AUDIENCES)


@app.route("/pilot/<audience>")
def pilot_form_page(audience: str):
    """One form, at its own address, so a link can carry the audience.

    The audience is the path and nothing else. No query parameter is read here, which is why
    a link with a campaign's tracking on the end lands on the same form as the bare one.
    """
    if audience not in PILOT_AUDIENCES:
        return redirect("/pilot")
    return _render_pilot(audience=audience)


def _pilot_post(audience: str):
    """Record one request from one form. It issues nothing: no case work, no pack, no access."""
    values = {name: request.form.get(name) or "" for name in PILOT_FORM_FIELDS}
    # One to three claims, each its own field, and the request holds the list. A page that
    # was rendered before claims became a list still posts one `claim_sentence`, so that is
    # read when no claim field arrived: an old page must not lose a request.
    claim_fields = [request.form.get("claim_%d" % position) or ""
                    for position in range(1, pilot_module.MAX_CLAIMS + 1)]
    if not any(claim_fields):
        # A form-encoded client may post the list itself, and a page rendered before claims
        # became a list posts one `claim_sentence`. Neither may lose a request.
        posted = request.form.getlist("claims")
        if posted:
            claim_fields = posted
        elif (request.form.get("claim_sentence") or "").strip():
            claim_fields = [request.form.get("claim_sentence") or ""]
    values["claims"] = claim_fields
    values["evidence_kinds"] = request.form.getlist("evidence_kinds")
    try:
        record = pilot_module.submit(
            values, pilot_book(), address_hash=_address_hash(), audience=audience,
            email_notifier=current_app.config.get("ARSENAL_ACCESS_NOTIFIER"),
            email_settings_store=access())
    except pilot_module.PilotError as exc:
        if _prefers_html():
            return _render_pilot(values=values, error=exc.message, status=exc.http_status,
                                 error_field=exc.field, audience=audience)
        raise ApiDenied("invalid_request", exc.message, exc.http_status,
                        {"field": exc.field} if exc.field else None)
    if _prefers_html():
        return render_template("pilot_received.html", record=record), 201
    return current_call().respond(result={"request": record}, http_status=201, headers=NO_STORE)


@app.route("/pilot", methods=["POST"])
@form_route(bucket="pilot-request")
def pilot_submit():
    """The old address, kept working: a link already shared still files a request.

    It records the individual form, which is the one /pilot used to serve.
    """
    return _pilot_post(pilot_module.DEFAULT_AUDIENCE)


@app.route("/pilot/<audience>", methods=["POST"])
@form_route(bucket="pilot-request")
def pilot_submit_form(audience: str):
    """A submission is accepted only at the address of the form that asks those questions."""
    if audience not in PILOT_AUDIENCES:
        abort(404)
    return _pilot_post(audience)


@app.route("/api/admin/pilot", methods=["GET"])
@admin_route()
def api_admin_pilot():
    """The pilot requests, newest first: the queue a person works through by hand."""
    call = current_call()
    try:
        book = pilot_book()
        # The old single-document key is copied across on the first read, so the deploy that
        # turns the door on is the only step: no separate migration command to remember.
        counts = pilot_module.ensure_migrated(book)
        requests = pilot_module.list_requests(book)
    except pilot_module.PilotError as exc:
        raise ApiDenied("internal_error", exc.message, exc.http_status, {"reason": "pilot_unreadable"})
    return call.respond(result={"requests": requests, "total": len(requests),
                                "migration": counts,
                                "announcements": pilot_module.announcement_counts(requests),
                                "notifier": pilot_module.notifier_status(book=book)},
                        headers=NO_STORE)


@app.route("/api/admin/pilot/<case_id>/answer", methods=["GET"])
@admin_route()
def api_admin_pilot_answer(case_id: str):
    """The answer a person sends, as plain text, built from the stored request."""
    call = current_call()
    try:
        answer = pilot_module.answer_for(case_id, pilot_book())
    except pilot_module.PilotError as exc:
        raise ApiDenied("not_found" if exc.http_status == 404 else "internal_error",
                        exc.message, exc.http_status, {"reason": "pilot_answer"})
    return call.respond(result=answer, headers=NO_STORE)


@app.route("/api/admin/pilot/telegram-chat-id", methods=["GET"])
@admin_route()
def api_admin_pilot_telegram_chat_id():
    """Read the bot's latest chat id, store it, and show the owner where it went.

    Reading is not sending: nothing is announced here. The value is written to the store the
    requests live in, so the announcement path can use it without a redeploy. When the
    deployment also sets TELEGRAM_CHAT_ID, that variable wins and the answer says so.
    """
    call = current_call()
    try:
        chat_id = pilot_module.latest_chat_id()
    except pilot_module.PilotError as exc:
        raise ApiDenied("internal_error", exc.message, exc.http_status,
                        {"reason": "pilot_telegram_read"})
    book = pilot_book()
    stored = False
    try:
        book.set_setting(pilot_module.CHAT_SETTING, chat_id)
        stored = True
    except Exception:  # noqa: BLE001 - a store that cannot keep it still shows the id
        stored = False
    resolved = pilot_module.resolve_chat(book=book)
    return call.respond(result={"chat_id": chat_id,
                                "variable": pilot_module.TELEGRAM_CHAT_ENV,
                                "stored": stored,
                                "chat_source": resolved["source"],
                                "conflict": resolved["conflict"]},
                        headers=NO_STORE)


@app.route("/api/admin/pilot/<case_id>/notify", methods=["POST"])
@admin_route()
def api_admin_pilot_notify(case_id: str):
    """Try the announcement again for one request. The request itself is not touched."""
    call = current_call()
    try:
        record = pilot_module.retry_notification(
            case_id, pilot_book(),
            email_notifier=current_app.config.get("ARSENAL_ACCESS_NOTIFIER"),
            email_settings_store=access())
    except pilot_module.PilotError as exc:
        raise ApiDenied("not_found" if exc.http_status == 404 else "internal_error",
                        exc.message, exc.http_status, {"reason": "pilot_notify"})
    return call.respond(result={"request": record, "notification": record.get("notification")},
                        headers=NO_STORE)


@app.route("/api/admin/pilot/<case_id>/claim", methods=["POST"])
@admin_route()
def api_admin_pilot_claim(case_id: str):
    """Decide one claim of one request. The request stays one unit.

    A request is not split into three rows because its claims are decided separately: the
    decision lands on the claim, and the request's own status is recomputed from all of them.
    """
    call = current_call()
    body = _json_body()
    try:
        record = pilot_module.set_claim_status(case_id, body.get("index"), body.get("status"),
                                               pilot_book())
    except pilot_module.PilotError as exc:
        raise ApiDenied("not_found" if exc.http_status == 404 else "invalid_request",
                        exc.message, exc.http_status, {"reason": "pilot_claim"})
    return call.respond(result={"request": record}, headers=NO_STORE)


@app.route("/api/admin/pilot/<case_id>", methods=["DELETE"])
@admin_route()
def api_admin_pilot_delete(case_id: str):
    """Delete one pilot request by its case id, and nothing else."""
    call = current_call()
    try:
        result = pilot_module.delete(case_id, pilot_book())
    except pilot_module.PilotError as exc:
        raise ApiDenied("not_found" if exc.http_status == 404 else "internal_error",
                        exc.message, exc.http_status, {"reason": "pilot_delete"})
    return call.respond(result=result, headers=NO_STORE)


def _build_facts() -> Dict[str, str]:
    """What this page is running, so a screenshot can be traced to a commit.

    A page that names neither its commit nor its deployment is a page a reviewer has to
    guess about: "it works on my tab" and "it works on production" then look the same.
    Vercel puts both in the environment; a local run says so instead of borrowing
    production's name.
    """
    commit = (os.environ.get("VERCEL_GIT_COMMIT_SHA") or "").strip()
    ref = (os.environ.get("VERCEL_GIT_COMMIT_REF") or "").strip()
    environment_name = (os.environ.get("VERCEL_ENV") or "").strip()
    return {
        "commit": commit[:7] if commit else "local",
        "commit_full": commit,
        "ref": ref,
        "environment": environment_name or "not a Vercel deployment",
    }


@app.route("/admin")
def admin_page():
    """The admin shell.

    The page itself holds nothing: every panel call carries the secret in a
    header, and the browser keeps it in sessionStorage for the tab's lifetime.
    No cookie, no session, no account.

    On a deployment that is not production the store is a different document, and this is
    where it is filled with the fabricated records the preview shows: a preview that
    opened on an empty store would look broken, and one that opened on production's store
    would be production. The page says in its face that it is a preview.
    """
    preview = environment.is_preview()
    if preview:
        preview_data.ensure_seeded()
    return render_template(
        "admin.html",
        admin_header=ADMIN_HEADER,
        secret_env=ADMIN_SECRET_ENV,
        secret_configured=admin_configured(),
        preview=preview,
        environment_name=environment.environment(),
        build=_build_facts(),
        deployment=request.host,
    )


@app.route("/api/admin/artefacts/claim", methods=["POST"])
@admin_route()
def api_admin_artefacts_claim():
    """Give the ownerless artefacts to one caller, by label.

    An artefact recorded before ownership existed is readable by the admin view
    and by nobody else, which is safe and useless: it is the admin's job to say
    whose it is, and this is where that is said. It is idempotent - a second call
    finds nothing unowned and reports zero rather than moving anything twice.
    """
    call = current_call()
    body = _json_body()
    label = str(body.get("label") or "").strip()
    if not label:
        raise ApiDenied(
            "invalid_request",
            "A claim needs the caller label to give the ownerless artefacts to.",
            400,
            {"reason": "label_required"},
        )
    try:
        known = {str(row.get("label") or "") for row in access().list_callers()}
    except AccessError as exc:
        raise _access_denied(exc)
    if label not in known:
        # An assignment has to name a caller that exists. A typo here would
        # otherwise write an owner no key can ever match: the artefacts would
        # leave the admin's view and belong to nobody at all.
        raise ApiDenied(
            "invalid_request",
            "No caller is labelled %r on this deployment, so there is nobody to give "
            "the ownerless artefacts to. Use a label from GET /api/admin/callers." % label,
            400,
            {"reason": "unknown_caller"},
        )
    try:
        result = _artefact_book().claim_unowned({"label": label}, actor=ADMIN_ACTOR)
    except artefacts.ArtefactError as exc:
        raise ApiDenied(exc.code, exc.message, exc.http_status, {"reason": exc.code})
    return call.respond(result=result)


@app.route("/api/admin/session", methods=["GET"])
@admin_route()
def api_admin_session():
    """What the admin view may do, once the secret is accepted."""
    call = current_call()
    return call.respond(
        result={
            "ok": True,
            "plans": PLANS.summary(),
            "access": access().summary(),
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/requests", methods=["GET"])
@admin_route()
def api_admin_requests():
    call = current_call()
    try:
        requests = access().list_requests()
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(
        result={
            "requests": requests,
            "total": len(requests),
            "pending": sum(1 for item in requests if item["status"] == "pending"),
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/callers", methods=["GET"])
@admin_route()
def api_admin_callers():
    call = current_call()
    try:
        callers = access().list_callers()
    except AccessError as exc:
        raise _access_denied(exc)
    # The numbers are on every row already; what is left of today's quota is one
    # read of the ledger for the whole page, not one per caller.
    wanted = {row["account"]: row["daily_quota"] for row in callers
              if row.get("account") and row.get("daily_quota")}
    try:
        statuses = quota_model.QUOTA.statuses(wanted)
    except Exception:  # noqa: BLE001 - the page still lists keys without the counter
        statuses = {}
    for row in callers:
        row["quota"] = statuses.get(row.get("account") or "")
    return call.respond(
        result={
            "callers": callers,
            "total": len(callers),
            "active": sum(1 for item in callers if item["status"] == "active"),
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/requests/<request_id>/approve", methods=["POST"])
@admin_route()
def api_admin_approve(request_id: str):
    """Approve a request: create the caller and show its key, once."""
    call = current_call()
    body = _json_body()
    try:
        caller, plaintext = access().approve(
            request_id,
            body.get("label"),
            body.get("plan"),
            body.get("note"),
            expires_at=body.get("expires_at"),
            account=body.get("account"),
        )
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(
        result={
            "caller": caller,
            "key": plaintext,
            "key_shown_once": True,
            "note": (
                "Only the hash is stored. Copy this key now: it cannot be shown again."
            ),
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/requests/<request_id>/reject", methods=["POST"])
@admin_route()
def api_admin_reject(request_id: str):
    call = current_call()
    body = _json_body()
    try:
        request_record = access().reject(request_id, body.get("note"))
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result={"request": request_record}, headers=NO_STORE)


@app.route("/api/admin/access-notification", methods=["GET"])
@admin_route()
def api_admin_access_notification():
    """Where a new access request is announced, and whether it could be.

    It reports the credential as configured or not, never its value, so the page can
    say "set RESEND_API_KEY" rather than leaving a failed send unexplained.
    """
    call = current_call()
    store = access()
    resolved = access_notifications.resolve_destination(store=store)
    transport = access_notifications.transport_name()
    settings = access_notifications.smtp_settings()
    return call.respond(result={
        "destination": resolved["address"],
        "source": resolved["source"],
        "stored": resolved["stored"],
        "conflict": resolved["conflict"],
        "variable": access_notifications.DESTINATION_ENV,
        "transport": transport,
        # Which variable to name depends on which transport was chosen: naming the
        # other one sends the owner to a dashboard that would not change anything.
        "credential_variable": (access_notifications.SMTP_PASS_ENV if transport == "smtp"
                                else access_notifications.API_KEY_ENV),
        "credential_configured": transport != "none",
        "sender": (settings["user"] if settings else access_notifications.sender()),
        "smtp_user": settings["user"] if settings else None,
        "smtp_host": settings["host"] if settings else None,
        "smtp_port": settings["port"] if settings else None,
        "app_password_note": (access_notifications.SMTP_CAVEAT if settings else None),
        "admin_url_configured": access_notifications.admin_url() is not None,
        "postal_address": access_notifications.postal_address(store=store),
        "postal_variable": access_notifications.POSTAL_ADDRESS_ENV,
        "sends_today": len([item for item in store.invitation_sends()
                            if float(item.get("epoch") or 0) > time.time() - 86400]),
        "sends_limit": access_module.MAX_INVITATION_SENDS_PER_DAY,
        "suppressed": len(store.suppressions()),
    }, headers=NO_STORE)


@app.route("/api/admin/access-notification/save", methods=["POST"])
@admin_route()
def api_admin_set_access_notification():
    """Save the destination the page will use. The deployment's variable still wins."""
    call = current_call()
    body = _json_body()
    address = str(body.get("email") or "").strip()
    if not access_notifications.looks_like_an_address(address):
        raise ApiDenied("invalid_request",
                        "That is not an email address, so nothing was saved. A wrong "
                        "destination is worse than none: it fails silently in an inbox "
                        "nobody reads.", 400, {"reason": "destination_invalid"})
    postal = " ".join(str(body.get("postal_address") or "").split())
    if postal and (len(postal) < 8 or len(postal) > 200 or "@" in postal):
        raise ApiDenied("invalid_request",
                        "A postal address is one line, 8 to 200 characters, with no email "
                        "address in it. It is published in every invitation, so use a work "
                        "address or a PO box rather than a home address.", 400,
                        {"reason": "postal_address_invalid"})
    store = access()
    try:
        store.set_setting(access_notifications.ACCESS_NOTIFICATION_SETTING, address)
        if postal:
            store.set_setting(access_notifications.POSTAL_ADDRESS_SETTING, postal)
    except AccessError as exc:
        raise _access_denied(exc)
    resolved = access_notifications.resolve_destination(store=store)
    return call.respond(result={"destination": resolved["address"],
                                "source": resolved["source"],
                                "stored": resolved["stored"],
                                "conflict": resolved["conflict"]},
                        headers=NO_STORE)


@app.route("/api/admin/requests/<request_id>/notify", methods=["POST"])
@admin_route()
def api_admin_request_notify(request_id: str):
    """Try one request's announcement again. The request itself is not touched."""
    call = current_call()
    store = access()
    record = store.request(request_id)
    state = access_notifications.notify(
        store, record, notifier=current_app.config.get("ARSENAL_ACCESS_NOTIFIER"))
    return call.respond(result={"request": record, "notification": state}, headers=NO_STORE)


@app.route("/api/admin/invitations", methods=["GET"])
@admin_route()
def api_admin_invitations():
    """Every invitation, newest first, with the state a reader should see."""
    call = current_call()
    rows = []
    for invitation in access().invitations():
        row = dict(invitation)
        row.pop("digest", None)          # a digest never leaves the store
        row["state"] = invitations.state_of(invitation)
        rows.append(row)
    return call.respond(result={"invitations": rows,
                                "expiry_days": invitations.EXPIRY_DAYS,
                                "redeem_per_minute": invitations.REDEEM_PER_MINUTE},
                        headers=NO_STORE)


@app.route("/api/admin/invitations/send", methods=["POST"])
@admin_route()
def api_admin_invitation_send():
    """Mint an invitation and email its link. The token is never returned to the page."""
    call = current_call()
    body = _json_body()
    address = str(body.get("email") or "").strip()
    name = str(body.get("name") or "").strip() or None
    reason = " ".join(str(body.get("reason") or "").split())
    if not access_notifications.looks_like_an_address(address):
        raise ApiDenied("invalid_request",
                        "That is not an email address, so nothing was sent.",
                        400, {"reason": "destination_invalid"})
    if len(reason) < invitations.MIN_REASON:
        raise ApiDenied(
            "invalid_request",
            "Say why this person is being invited: one line, at least %d characters. It is "
            "carried in the email, so the recipient reads the reason you had to give."
            % invitations.MIN_REASON, 400, {"reason": "reason_required"})
    existing = [caller for caller in access().list_callers()
                if str(caller.get("account") or "").lower() == address.lower()]
    if existing:
        raise ApiDenied("invalid_request",
                        "That address already has a caller (%s). Reissue that key instead of "
                        "inviting it again." % existing[0]["label"], 409,
                        {"reason": "caller_exists"})
    try:
        minted = invitations.mint(access(), address, name=name, reason=reason, issuer="admin")
    except AccessError as exc:
        raise _access_denied(exc)
    token = minted["token"]
    event = access_notifications.event_for(
        access_notifications.INVITATION, request_id=minted["invitation"]["id"],
        name=name or address, email=address, arrived_at=minted["invitation"]["created_at"],
        audience="invited from the admin page")
    event["link"] = invitations.link_for(token)
    event["reason"] = reason
    event["unsubscribe"] = invitations.unsubscribe_link(address)
    event["postal_address"] = access_notifications.postal_address(store=access())
    state = access_notifications.announce(
        event, notifier=current_app.config.get("ARSENAL_ACCESS_NOTIFIER"), store=access(),
        destination=address)
    if state.get("state") == access_notifications.NOTIFY_SENT:
        invitations.mark_sent(access(), minted["invitation"]["id"])
    else:
        invitations.mark_failed(access(), minted["invitation"]["id"],
                                state.get("last_error") or "the email was not sent")
    row = dict(access().invitation(minted["invitation"]["id"]))
    row.pop("digest", None)
    row["state"] = invitations.state_of(row)
    return call.respond(result={"invitation": row, "email": state}, headers=NO_STORE)


@app.route("/api/admin/invitations/<invitation_id>/resend", methods=["POST"])
@admin_route()
def api_admin_invitation_resend(invitation_id: str):
    """Send the invitation again. The old link dies here: only a digest is stored."""
    call = current_call()
    store = access()
    try:
        current = store.invitation(invitation_id)
        if invitations.state_of(current) in ("redeemed", "revoked", "expired"):
            raise ApiDenied("invalid_request",
                            "That invitation is %s, so it cannot be sent again. Send a new one."
                            % invitations.state_of(current), 409,
                            {"reason": "invitation_not_live"})
        rotated = invitations.build(current["email"], name=current.get("name"),
                                    reason=current.get("reason"), issuer="admin")
        try:
            store.replace_invitation(invitation_id, rotated["invitation"], kind="resend")
        except AccessError as exc:
            raise _access_denied(exc)
    except AccessError as exc:
        raise _access_denied(exc)
    event = access_notifications.event_for(
        access_notifications.INVITATION, request_id=rotated["invitation"]["id"],
        name=current.get("name") or current["email"], email=current["email"],
        arrived_at=rotated["invitation"]["created_at"], audience="invited from the admin page")
    event["link"] = invitations.link_for(rotated["token"])
    event["reason"] = current.get("reason")
    event["unsubscribe"] = invitations.unsubscribe_link(current["email"])
    event["postal_address"] = access_notifications.postal_address(store=store)
    state = access_notifications.announce(
        event, notifier=current_app.config.get("ARSENAL_ACCESS_NOTIFIER"), store=store,
        destination=current["email"])
    if state.get("state") == access_notifications.NOTIFY_SENT:
        invitations.mark_sent(store, rotated["invitation"]["id"])
    else:
        invitations.mark_failed(store, rotated["invitation"]["id"],
                                state.get("last_error") or "the email was not sent")
    row = dict(store.invitation(rotated["invitation"]["id"]))
    row.pop("digest", None)
    row["state"] = invitations.state_of(row)
    return call.respond(result={"invitation": row, "email": state}, headers=NO_STORE)


@app.route("/api/admin/invitations/<invitation_id>/revoke", methods=["POST"])
@admin_route()
def api_admin_invitation_revoke(invitation_id: str):
    """Withdraw an unused invitation. A redeemed one is spent, not revocable."""
    call = current_call()
    try:
        invitation = invitations.revoke(access(), invitation_id)
    except AccessError as exc:
        raise _access_denied(exc)
    row = dict(invitation)
    row.pop("digest", None)
    row["state"] = invitations.state_of(row)
    return call.respond(result={"invitation": row}, headers=NO_STORE)


@app.route("/invite/<token>", methods=["GET"])
def invite_page(token: str):
    """The page a person opens from the link. It issues nothing until they press the button."""
    store = access()
    invitation = invitations.find(store, token)
    if invitation is None:
        return render_template("invite.html", state="unknown",
                               sentence=invitations.REFUSALS["unknown"]), 404
    state = invitations.state_of(invitation)
    if state not in ("pending", "sent", "failed"):
        sentence = invitations.REFUSALS.get(state, invitations.REFUSALS["unknown"])
        return render_template("invite.html", state=state, sentence=sentence), 410
    return render_template("invite.html", state="live", token=token,
                           email=invitation.get("email"),
                           name=invitation.get("name"),
                           expires_at=invitations.human_date(invitation.get("expires_at")))


@app.route("/invite/<token>", methods=["POST"])
@open_route(limit=60)
def invite_redeem(token: str):
    """Spend the invitation and show the key once, to the person who redeemed it."""
    allowed, _remaining, retry_after = LIMITER.hit(
        "invite|" + _address_hash(), invitations.REDEEM_PER_MINUTE)
    if not allowed:
        return render_template(
            "invite.html", state="throttled",
            sentence="Too many attempts from this address. Wait %d seconds and try again."
                     % retry_after), 429
    try:
        result = invitations.redeem(access(), token)
    except AccessError as exc:
        state = getattr(exc, "reason", "") or "unknown"
        status = exc.http_status if exc.http_status in (404, 409, 410) else 400
        return render_template("invite.html", state=state, sentence=exc.message), status
    return render_template("invite.html", state="redeemed", key=result["key"],
                           label=result["caller"]["label"])


@app.route("/unsubscribe/<token>", methods=["GET"])
def unsubscribe_page(token: str):
    """The page an unsubscribe link opens. It changes nothing: a GET is what a scanner does.

    A mail client that follows every link in a message must not be able to unsubscribe
    somebody, so the GET only asks, and the POST beside it is the only thing that writes.
    """
    address = invitations.unsubscribe_address(token)
    if address is None:
        return render_template(
            "unsubscribe.html", state="unknown",
            sentence="That link is not one this deployment signed, so nothing was changed. "
                     "If you want no more invitations, reply to the invitation you received."
        ), 404
    return render_template("unsubscribe.html", state="confirm", address=address, token=token)


@app.route("/unsubscribe/<token>", methods=["POST"])
@open_route(limit=60)
def unsubscribe_confirm(token: str):
    """The press that writes the suppression."""
    address = invitations.unsubscribe_address(token)
    if address is None:
        return render_template(
            "unsubscribe.html", state="unknown",
            sentence="That link is not one this deployment signed, so nothing was changed."
        ), 404
    access().suppress(address, source="unsubscribe link")
    return render_template("unsubscribe.html", state="done", address=address)


@app.route("/api/admin/callers/<caller_id>/plan", methods=["POST"])
@admin_route()
def api_admin_set_plan(caller_id: str):
    """Move a caller between plans. A paid tier is another entry in config/plans.json."""
    call = current_call()
    body = _json_body()
    try:
        caller = access().set_plan(caller_id, body.get("plan"))
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result={"caller": caller}, headers=NO_STORE)


@app.route("/api/admin/callers/<caller_id>/limits", methods=["POST"])
@admin_route()
def api_admin_set_limits(caller_id: str):
    """Declare temporary numbers for one caller: three integers, a reason, an end date.

    The only way to give a key more than its plan's numbers, and it is temporary by
    construction. A null in any field is refused, and the change is written to the
    event list with what it replaced.
    """
    call = current_call()
    body = _json_body()
    try:
        caller = access().set_limits(caller_id, body)
    except AccessError as exc:
        raise _access_denied(exc)
    except limits_model.LimitError as exc:
        raise ApiDenied("invalid_request", str(exc), 400, {"reason": "invalid_limits"})
    return call.respond(result={"caller": caller}, headers=NO_STORE)


@app.route("/api/admin/callers/<caller_id>/limits/clear", methods=["POST"])
@admin_route()
def api_admin_clear_limits(caller_id: str):
    """Drop an exception; the plan's numbers are in force on the next request."""
    call = current_call()
    body = _json_body()
    try:
        caller = access().clear_limits(caller_id, str(body.get("reason") or ""))
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result={"caller": caller}, headers=NO_STORE)


@app.route("/api/admin/events", methods=["GET"])
@admin_route()
def api_admin_events():
    """What changed about a key, from what to what, and why. Newest first."""
    call = current_call()
    try:
        limit = int(request.args.get("limit") or 100)
    except (TypeError, ValueError):
        limit = 100
    try:
        events = access().events(limit)
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result={"events": events, "count": len(events)}, headers=NO_STORE)


@app.route("/api/admin/limits/migrate", methods=["POST"])
@admin_route()
def api_admin_migrate_limits():
    """Give every key that carried a null ceiling an explicit number, and say so.

    Runs once on a deploy that can read its store; this route is how the operator
    sees what it did, or runs it again after a state document was restored from an
    older copy. It is idempotent: a second run converts nothing.
    """
    call = current_call()
    try:
        result = access().migrate_null_limits()
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result=result, headers=NO_STORE)


@app.route("/api/admin/callers/<caller_id>/reissue", methods=["POST"])
@admin_route()
def api_admin_reissue(caller_id: str):
    """Mint a new key for an existing caller. The old one stops resolving on the next request."""
    call = current_call()
    try:
        caller, plaintext = access().reissue(caller_id)
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(
        result={
            "caller": caller,
            "key": plaintext,
            "key_shown_once": True,
            "note": (
                "Only the hash is stored. Copy this key now: it cannot be shown again. "
                "The previous key for this caller stopped working."
            ),
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/callers/<caller_id>/suspend", methods=["POST"])
@admin_route()
def api_admin_suspend(caller_id: str):
    """Suspend a caller. In force on its next request, not at the next deploy."""
    call = current_call()
    try:
        caller = access().suspend(caller_id)
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result={"caller": caller}, headers=NO_STORE)


@app.route("/api/admin/requests/<request_id>", methods=["DELETE"])
@admin_route()
def api_admin_delete_request(request_id: str):
    """Delete one access request, decided or pending. The person goes with it.

    A record of the deletion stays: the time, the actor and the kind of object,
    never the name, the address or an id. A request that is not there answers
    404, so a second delete says so plainly instead of looking like a failure.
    """
    call = current_call()
    try:
        result = access().delete_request(request_id, actor=ADMIN_ACTOR)
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result=result, headers=NO_STORE)


@app.route("/api/admin/callers/<caller_id>", methods=["DELETE"])
@admin_route()
def api_admin_delete_caller(caller_id: str):
    """Delete one caller. Its key is revoked in the same save, never after."""
    call = current_call()
    try:
        result = access().delete_caller(caller_id, actor=ADMIN_ACTOR)
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result=result, headers=NO_STORE)


@app.route("/api/admin/deletions", methods=["GET"])
@admin_route()
def api_admin_deletions():
    """What deletions left behind: when, who, and the kind of object. Nothing else."""
    call = current_call()
    try:
        deletions = access().list_deletions()
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(
        result={"deletions": deletions, "total": len(deletions)},
        headers=NO_STORE,
    )


@app.route("/api/admin/ops", methods=["GET"])
@admin_route()
def api_admin_ops():
    """The operation sets, which key is on which, and every change made to them.

    One read for the page: the sets with their sizes, the assignments, the inventory
    for every key the access layer knows, the keys with no set, and the log. A key
    with no set is listed as unassigned rather than left out - an inventory that
    omits it is how a default deny turns into an unexplained refusal.
    """
    call = current_call()
    book = ops_model.Ops()
    document = book.document()
    try:
        callers = access().list_callers()
    except AccessError:
        callers = []
    labels = [str(row.get("label")) for row in callers if row.get("label")]
    return call.respond(
        result={
            "sets": [
                {"name": name, "tools": len(entry["tools"]),
                 "tool_ids": entry["tools"],
                 "review_by": entry.get("review_by") or "",
                 "description": entry.get("description") or ""}
                for name, entry in sorted(document["sets"].items())
            ],
            "assignments": document["assignments"],
            "inventory": book.inventory(labels),
            "unassigned": [label for label in labels if label not in document["assignments"]],
            "log": book.log(50),
            "tools_known": len(registry().tools),
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/ops/assign", methods=["POST"])
@admin_route()
def api_admin_ops_assign():
    """Put a key on a set, or take it off one. The change is logged with who made it."""
    call = current_call()
    body = _request_body() or {}
    label = str(body.get("label") or "").strip()
    name = str(body.get("set") or "").strip()
    if not label:
        raise ApiDenied("invalid_request", "Name the key label to assign.", 400)
    book = ops_model.Ops()
    try:
        if name:
            book.assign(label, name, actor=call.caller_id, note=body.get("note"))
        else:
            book.unassign(label, actor=call.caller_id, note=body.get("note"))
    except ops_model.OpsError as exc:
        raise ApiDenied("invalid_request", str(exc), 400)
    return call.respond(
        result={"assignments": book.assignments(), "log": book.log(10)},
        headers=NO_STORE,
    )


@app.route("/api/admin/ops/set", methods=["POST"])
@admin_route()
def api_admin_ops_set():
    """Replace a set's tool list. A set is a list of tools, never a pattern."""
    call = current_call()
    body = _request_body() or {}
    name = str(body.get("name") or "").strip()
    tools = body.get("tools")
    if not name or not isinstance(tools, list):
        raise ApiDenied("invalid_request",
                        "Name the set and give its tools as a list of tool ids.", 400)
    book = ops_model.Ops()
    try:
        entry = book.edit_set(name, [str(tool) for tool in tools],
                              actor=call.caller_id, note=body.get("note"))
    except ops_model.OpsError as exc:
        raise ApiDenied("invalid_request", str(exc), 400)
    return call.respond(
        result={"set": {"name": name, "tools": len(entry["tools"])},
                "log": book.log(10)},
        headers=NO_STORE,
    )


@app.route("/api/admin/history", methods=["GET"])
@admin_route()
def api_admin_history():
    """Every caller's runs, with the label each one belongs to.

    The admin view is the only reader that sees across callers. It is the same
    document the callers read, filtered the other way, so a run cannot be in one
    view and not the other.
    """
    call = current_call()
    program = (request.args.get("program") or "").strip() or None
    book = history_book()
    try:
        rows = book.runs(program=program, limit=200)
        targets = book.targets(program)
    except history.HistoryError as exc:
        raise ApiDenied("state_unavailable", str(exc), 503)
    return call.respond(
        result={
            "program": program,
            "runs": [
                {
                    "run_id": row.get("run_id"),
                    "at": row.get("at"),
                    "route": row.get("route"),
                    "program": row.get("program"),
                    "target": row.get("target"),
                    "verdict": row.get("verdict"),
                    "owner": (history.owner_of(row) or {}).get("label"),
                    "counts": row.get("counts"),
                }
                for row in rows
            ],
            "targets": targets,
            "storage": book.storage(),
            "scope": "every caller's runs (admin view)",
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/history/run/<run_id>", methods=["GET"])
@admin_route()
def api_admin_history_run(run_id: str):
    call = current_call()
    run = history_book().run(run_id)
    if run is None:
        raise ApiDenied("not_found", "No run with that id is kept.", 404, {"run_id": run_id})
    return call.respond(result={"run": run, "owner": history.owner_of(run)},
                        headers=NO_STORE)


@app.route("/api/admin/history/claim", methods=["POST"])
@admin_route()
def api_admin_history_claim():
    """Give the runs kept before owners existed to one caller.

    The runs made before this record carried an owner belong to nobody, so a
    caller that had history yesterday would open the panel to an empty list
    today. This is the one-time move that hands them back, and it says how many
    runs it moved.
    """
    call = current_call()
    body = _json_body()
    label = str(body.get("label") or "").strip()
    if not label:
        raise ApiDenied("invalid_request", "label is required: name the caller the "
                        "unowned runs belong to.", 400, {"reason": "label_required"})
    try:
        known = {str(row.get("label") or "") for row in access().list_callers()}
    except AccessError as exc:
        raise _access_denied(exc)
    if label not in known:
        # The same check the artefact claim makes. Without it a typo writes an owner
        # no key can ever match: the runs leave every caller's view and belong to
        # nobody at all.
        raise ApiDenied(
            "invalid_request",
            "No caller is labelled %r on this deployment, so there is nobody to give "
            "the unowned runs to. Use a label from GET /api/admin/callers." % label,
            400,
            {"reason": "unknown_caller"},
        )
    try:
        moved = history_book().claim_unowned({"id": "key:" + label, "label": label})
    except history.HistoryError as exc:
        raise ApiDenied("state_unavailable", str(exc), 503)
    return call.respond(result=moved, headers=NO_STORE)


@app.route("/api/admin/usage", methods=["GET"])
@admin_route()
def api_admin_usage():
    """What each key did: the label, the tool, the target, when, and how it ended.

    A record, not a monitor: it answers a question asked after the fact, and it
    never reads a caller's result.
    """
    call = current_call()
    label = (request.args.get("label") or "").strip() or None
    try:
        limit = int(request.args.get("limit") or 50)
    except ValueError:
        raise ApiDenied("invalid_request", "limit must be a number.", 400)
    book = usage_book()
    return call.respond(
        result={
            "entries": book.entries(label=label, limit=min(max(limit, 1), 500)),
            "counts": book.counts(),
            "storage": book.storage(),
            "first_verified_result": first_results().summary(),
        },
        headers=NO_STORE,
    )


@app.route("/api/admin/callers/<caller_id>/reactivate", methods=["POST"])
@admin_route()
def api_admin_reactivate(caller_id: str):
    call = current_call()
    try:
        caller = access().reactivate(caller_id)
    except AccessError as exc:
        raise _access_denied(exc)
    return call.respond(result={"caller": caller}, headers=NO_STORE)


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
    # A platform hands the port in the environment and routes to it; a local run
    # has no PORT and keeps the old default.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT") or 5000),
            debug=os.environ.get("FLASK_DEBUG") == "1")

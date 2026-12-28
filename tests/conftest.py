# -*- coding: utf-8 -*-
"""Shared fixtures: an app client with a stored test engagement and a test key."""
from __future__ import annotations

import json
import os
import sys

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

@pytest.fixture
def policy_read_named_nothing(monkeypatch):
    """Answer the identification gate the way a run whose policy was read does.

    The stored engagement these fixtures carry has no policy text and the test
    deployment has no HackerOne key, so a run through the recon routes is refused
    before it starts. That is the gate working, and tests/test_program_identification.py
    covers it. Tests about what the chain does with a run need the run to start,
    so they say what the read found: this program's policy names no
    identification header, read for this run from a snapshot.
    """
    import app as A

    monkeypatch.setattr(A, "_identification_block", lambda *a, **k: {
        "headers": {},
        "problems": [],
        "state": "policy_read_silent",
        "snapshot": {"sha256": "test-snapshot", "read_at": "2026-12-23T00:00:00Z",
                     "source": "test"},
    })


TEST_KEY = "test-key-0123456789abcdefghijklmnop"
REVOKED_KEY = "revoked-key-0123456789abcdefghij"
PROGRAM = "test-program"
SCOPE_HOST = "in-scope.test"
WILDCARD_ZONE = "wild.test"


def _hours_ago(hours):
    """An ISO instant a few hours back, so a fixture is fresh whenever it runs."""
    import datetime

    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def engagement_record(program=PROGRAM, rate=50):
    return {
        "program": program,
        "program_name": "Test Program",
        "program_url": "https://hackerone.com/%s" % program,
        "source": "manual",
        "stored_at": "2026-12-15T12:00:00.000Z",
        # The read behind that posture: when it happened and what it read. A fixture
        # without it is an undated reading, and the gate refuses those until the
        # policy is read again.
        "policy_read": {"at": _hours_ago(2), "sha256": "0" * 64},
        "rate_limit_per_minute": rate,
        "assets": [
            {"type": "exact", "value": SCOPE_HOST},
            {"type": "wildcard", "value": "*.%s" % WILDCARD_ZONE},
            {"type": "cidr", "value": "192.0.2.0/24"},
        ],
        "out_of_scope": [{"type": "exact", "value": "blocked.%s" % WILDCARD_ZONE}],
        # The program's own posture on automated tools, as an engagement records
        # it. Without it the policy gate has nothing to read and refuses, which
        # is the correct behaviour and would make every fixture run refused.
        "automation": {
            "state": "allowed",
            "quote": "Automated scanning of the in-scope assets is permitted.",
            "section": "Testing rules",
        },
    }


@pytest.fixture
def declare_tools(monkeypatch):
    """Declare output classes for the tools a test runs.

    The catalogue declares one tool. A test that runs another one declares it
    here, in its own declarations document, so the refusal it is testing is the
    one it means to test and not the undeclared-tool question. Nothing is
    declared globally: a test that does not ask for this still meets the
    catalogue as it ships.
    """
    from engine import class_filter

    def _declare(*tool_ids, classes=("missing_security_header",)):
        document = json.loads(json.dumps(class_filter.load_declarations()))
        for tool_id in tool_ids:
            document["tools"][tool_id] = {"action": "read",
                                          "output_classes": list(classes)}
        monkeypatch.setattr(class_filter, "load_declarations", lambda: document)
        return document

    return _declare


@pytest.fixture
def declare_the_catalogue(monkeypatch):
    """Declare every tool in the catalogue, for a test about something else.

    The panel and the gate have to agree about what is offered; a test of that
    agreement should not also be a test of which tools have been answered for,
    so it declares the whole catalogue and says so here.
    """
    from engine import class_filter

    def _declare(classes=("missing_security_header",)):
        catalogue = json.load(open(os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "data", "tools.json"), encoding="utf-8"))
        tools = catalogue["tools"] if isinstance(catalogue, dict) else catalogue
        document = json.loads(json.dumps(class_filter.load_declarations()))
        for tool in tools:
            document["tools"][tool["id"]] = {"action": "read",
                                             "output_classes": list(classes)}
        monkeypatch.setattr(class_filter, "load_declarations", lambda: document)
        return document

    return _declare

@pytest.fixture
def profile(monkeypatch):
    """A program whose requirements were read, and which requires no header.

    A program with no profile is a refusal - absence is not a decision - so a test
    that needs a runnable program takes this fixture and says so in its signature.
    It is not autouse: a test that asserts the refusal keeps asserting it.
    """
    from engine import program_profiles

    explicit_none = {"required_headers": {"headers": {}, "problems": [],
                                          "explicitly_none": True}}
    monkeypatch.setattr(program_profiles, "get_profile", lambda program: dict(explicit_none))
    return explicit_none


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    """Every test starts with empty rate limiters, a writable work dir and a
    private access state file, so no test reads or writes the real one."""
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("ARSENAL_WORK_DIR", str(tmp_path / "work"))
    monkeypatch.setenv("ARSENAL_STATE_PATH", str(tmp_path / "access_state.json"))
    for name in (
        # Which deployment this is: a developer's own environment must not make a test
        # look like a preview, and a preview must not leak into a production test.
        "ARSENAL_ENV",
        "VERCEL_ENV",
        "ARSENAL_STATE_URL",
        "ARSENAL_STATE_TOKEN",
        "ARSENAL_STATE_PREFIX",
        "UPSTASH_REDIS_REST_URL",
        "UPSTASH_REDIS_REST_TOKEN",
        "KV_REST_API_URL",
        "KV_REST_API_TOKEN",
        "ARSENAL_ADMIN_SECRET",
        # The notification destination: a value in a developer's own environment must
        # not silently give a test a destination it did not configure.
        "ARSENAL_ACCESS_NOTIFY_EMAIL",
    ):
        monkeypatch.delenv(name, raising=False)
    from engine import hackerone_api, quota, security

    security.LIMITER.reset()
    security.FORM_LIMITER.reset()
    # The quota ledger and the concurrency guard are process-wide and the ledger
    # remembers the store it first read, so both are reset and the store is dropped
    # to be chosen again from this test's environment.
    quota.QUOTA.reset()
    quota.QUOTA._store = None
    quota.CONCURRENCY.reset()
    # The HackerOne lookups cache per account and per program, and the program
    # records the card reads are remembered for the gate. Both are process-wide,
    # so one test could otherwise answer for another test's program.
    hackerone_api.CACHE.clear()
    hackerone_api._LIST_ATTRIBUTES.clear()
    # The guard's scope is process-wide too: install() sets the ceiling and set_scope()
    # sets what the next connection is judged against, and neither is undone by the test
    # that set it. A ceiling left behind by one test made the next one's connections fail
    # with "an absent scope is not an authorisation" - a property of the suite, not of the
    # guard. Each test gets the state it started with, and a test that wants a scope sets
    # its own.
    from engine import net_guard

    # The guard is process-wide on purpose - one install serves every request in the
    # process - so a test that installs it hands its scope to every test after it. That
    # leak made eleven files fail in a single-process run while each passed alone: a plain
    # GET to a local server was refused with "an absent scope is not an authorisation",
    # and `requests` was refused by the urllib3 subclass even after the stdlib class was
    # put back. `net_guard.snapshot()` and `restore()` exist for this: they cover the
    # stdlib class, the urllib3 subclasses, the ceiling, the current scope, the list name
    # and the expected hosts. Each test starts with the state it started with, and a test
    # that wants a scope installs its own.
    guard_state = net_guard.snapshot()
    yield
    net_guard.restore(guard_state)
    security.LIMITER.reset()
    security.FORM_LIMITER.reset()
    quota.QUOTA.reset()
    quota.QUOTA._store = None
    quota.CONCURRENCY.reset()
    hackerone_api.CACHE.clear()
    hackerone_api._LIST_ATTRIBUTES.clear()


@pytest.fixture
def keys_file(tmp_path):
    from engine.keys import hash_key

    payload = {
        "version": 1,
        "keys": [
            {
                "label": "test-caller",
                "sha256": hash_key(TEST_KEY),
                "created_at": "2026-12-15T12:00:00.000Z",
                "revoked": False,
            },
            {
                "label": "retired-caller",
                "sha256": hash_key(REVOKED_KEY),
                "created_at": "2026-12-15T12:00:00.000Z",
                "revoked": True,
            },
        ],
    }
    path = tmp_path / "api_keys.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


@pytest.fixture
def key_store(keys_file):
    from engine.keys import KeyStore

    return KeyStore(keys_file)


@pytest.fixture
def engagements_dir(tmp_path):
    directory = tmp_path / "engagements"
    directory.mkdir()
    (directory / ("%s.json" % PROGRAM)).write_text(
        json.dumps(engagement_record()), encoding="utf-8"
    )
    return str(directory)


@pytest.fixture
def store(engagements_dir):
    from engine.engagements import EngagementStore

    return EngagementStore(engagements_dir)


REAL_TOOLS_FOR = None
REAL_DENIAL = None


@pytest.fixture(autouse=True)
def operation_sets_cover_the_catalogue(monkeypatch):
    """The test deployment's keys may run the catalogue, unless a test says otherwise.

    In production a key runs only the tools its operation set names, and a key with no
    set runs nothing (engine/ops.py). Every test here issues keys with labels of its
    own, and each would otherwise be refused before it reached the thing it is about,
    so this fixture stands in for the assignment a deployment would have made.

    A test about operation sets takes `real_operation_sets`, which puts the real
    resolution back and seeds a document of its own. Nothing in production takes this
    path: the stand-in exists only in this file.
    """
    global REAL_TOOLS_FOR, REAL_DENIAL
    from engine import ops as ops_model

    REAL_TOOLS_FOR = ops_model.Ops.tools_for
    REAL_DENIAL = ops_model.Ops.denial
    with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        payload = json.load(handle)
    rows = payload["tools"] if isinstance(payload, dict) else payload
    catalogue = {row["id"] for row in rows}
    monkeypatch.setattr(ops_model.Ops, "tools_for", lambda self, label: set(catalogue))
    monkeypatch.setattr(ops_model.Ops, "denial", lambda self, label, tool_id: None)
    yield


@pytest.fixture
def real_operation_sets(monkeypatch):
    """The real operation-set resolution, for a test that is about it."""
    from engine import ops as ops_model

    assert REAL_TOOLS_FOR is not None, "the stand-in fixture did not run"
    monkeypatch.setattr(ops_model.Ops, "tools_for", REAL_TOOLS_FOR)
    monkeypatch.setattr(ops_model.Ops, "denial", REAL_DENIAL)
    return ops_model


@pytest.fixture
def client(engagements_dir, key_store):
    from app import app
    from engine.engagements import EngagementStore

    app.config["ARSENAL_ENGAGEMENT_STORE"] = EngagementStore(engagements_dir)
    app.config["ARSENAL_KEY_STORE"] = key_store
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def auth():
    return {"X-Arsenal-Key": TEST_KEY}


@pytest.fixture
def registry():
    from app import REGISTRY

    REGISTRY.reload()
    return REGISTRY



ADMIN_SECRET = "admin-secret-0123456789abcdefghijklmnop"


@pytest.fixture
def access(tmp_path, key_store):
    """The access layer over a private state file and the test key store."""
    from engine.access import AccessControl, FileStateStore
    from engine.plans import PlanCatalogue

    store = FileStateStore(str(tmp_path / "access_state.json"))
    return AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: store,
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )


@pytest.fixture
def admin_secret(monkeypatch):
    monkeypatch.setenv("ARSENAL_ADMIN_SECRET", ADMIN_SECRET)
    return ADMIN_SECRET


@pytest.fixture
def admin_headers(admin_secret):
    return {"X-Arsenal-Admin": admin_secret}


@pytest.fixture
def access_client(client, access):
    """A client whose routes use the test access layer."""
    from app import app

    previous = app.config.get("ARSENAL_ACCESS")
    app.config["ARSENAL_ACCESS"] = access
    try:
        yield client
    finally:
        if previous is None:
            app.config.pop("ARSENAL_ACCESS", None)
        else:
            app.config["ARSENAL_ACCESS"] = previous


# --------------------------------------------------------------------------
# A recon report built by hand, for the routes that read one
#
# engine.recon is tested against its own sources in test_recon_sources.py.
# These helpers are for its callers, which must never reach the network in a
# test. They live here rather than in a module of their own because
# scripts/audit_imports.py treats conftest as local and a new top-level test
# module would be reported as an undeclared third-party import.
# --------------------------------------------------------------------------
def recon_outcomes(*specs):
    """(id, label, state, detail, count) tuples -> the ledger a step carries."""
    return [
        {
            "id": spec[0],
            "label": spec[1],
            "step": spec[5] if len(spec) > 5 else "subdomains",
            "state": spec[2],
            "detail": spec[3],
            "count": spec[4],
            "duration_ms": 1,
            "url": "",
        }
        for spec in specs
    ]


def recon_report(
    target="in-scope.test",
    apex="in-scope.test",
    hosts=(),
    resolved=(),
    live=(),
    sentence="No source answered.",
    state=None,
    sources=None,
    findings=None,
    edge_only=False,
):
    """One report with every step present, in the shape engine.recon returns.

    `hosts` are the names the subdomain step found, `resolved` are the ones the
    DNS step was handed, and `live` are the ones that answered with an address.
    A host in `resolved` but not in `live` did not resolve.
    """
    host_list = list(hosts)
    resolved_list = list(resolved)
    live_set = set(live)
    dns_hosts = [
        {
            "host": host,
            "state": "answered" if host in live_set else "empty",
            "records": {},
            "addresses": ["192.0.2.10"] if host in live_set else [],
            "cnames": [],
            "nameservers": [],
            "edge": [],
            "duration_ms": 1,
        }
        for host in resolved_list
    ]
    step_state = state or ("answered" if host_list else "empty")
    return {
        "recon_version": "1",
        "target": target,
        "host": target,
        "apex": apex,
        "program": None,
        "started_at": "2026-12-18T00:00:00.000Z",
        "finished_at": "2026-12-18T00:00:01.000Z",
        "duration_ms": 1000,
        "steps": {
            "subdomains": {
                "state": step_state,
                "partial": False,
                "sentence": sentence,
                "duration_ms": 1,
                "outcomes": sources or [],
                "apex": apex,
                "count": len(host_list),
                "hosts": [
                    {"host": host, "sources": ["certspotter"], "ips": []} for host in host_list
                ],
                "resolved_hosts": resolved_list,
            },
            "dns": {
                "state": "answered" if dns_hosts else "could_not_ask",
                "partial": False,
                "sentence": "%d host(s) resolved" % len(dns_hosts),
                "duration_ms": 1,
                "outcomes": [],
                "count": len(dns_hosts),
                "hosts": dns_hosts,
            },
            "endpoints": {
                "state": "answered",
                "partial": False,
                "sentence": "no endpoint",
                "duration_ms": 1,
                "outcomes": [],
                "count": 0,
                "page_url": "",
                "endpoints": [],
            },
            "fingerprint": {
                "state": "answered",
                "partial": False,
                "sentence": "nothing named",
                "duration_ms": 1,
                "outcomes": [],
                "technologies": [],
            },
            "asn": {
                "state": "answered",
                "partial": False,
                "sentence": "one network",
                "duration_ms": 1,
                "outcomes": [],
                "records": [],
                "skipped_addresses": [],
            },
        },
        "edge": {
            "edge_only": edge_only,
            "cdns": ["Cloudflare"] if edge_only else [],
            "waf": [],
            "dns_provider": [],
            "evidence": [],
            "note": "",
        },
        "what_to_test": {"run": [], "skip": [], "notes": [], "edge_only": edge_only},
        "sources": sources or [],
        "summary": {},
        "findings": findings or [],
    }


def patch_recon_run(monkeypatch, built):
    """Point the chain at a built report and return the call log.

    Two paths, because the chain has two. A caller in the app's own process goes
    through engine.recon.run, which is patched first. The routes now run the chain
    in a child (runner.run_tool with module="engine.recon_child"), so the child's
    start is intercepted too and answers with the same report on stdout - the
    report is the child's last line, which is what the route reads. Any other
    run_tool call falls through to whatever the test patched, so a test that
    stubs a scan keeps its own stub.
    """
    import json as _json

    from engine import recon as recon_module
    from engine import runner as runner_module

    calls = {"count": 0}

    def fake_run(target, **kwargs):
        calls["count"] += 1
        calls["target"] = target
        calls["kwargs"] = kwargs
        return built

    monkeypatch.setattr(recon_module, "run", fake_run)
    inner = runner_module.run_tool

    def fake_run_tool(script_path=None, args=None, **kwargs):
        if kwargs.get("module") == "engine.recon_child":
            calls["count"] += 1
            calls["module"] = kwargs.get("module")
            calls["scope_hosts"] = kwargs.get("scope_hosts")
            calls["scope_list_name"] = kwargs.get("scope_list_name")
            calls["declarations"] = kwargs.get("declarations")
            return {"status": "ok", "exit_code": 0,
                    "stdout": _json.dumps(built) + "\n", "stderr": "",
                    "duration_ms": 1, "connections": 0, "guard": []}
        return inner(script_path, args, **kwargs)

    monkeypatch.setattr(runner_module, "run_tool", fake_run_tool)
    return calls


@pytest.fixture(autouse=True, scope="session")
def _no_network_credential_probe():
    """Tests never reach the HackerOne API.

    The credential preflight makes one authenticated request at the start of a
    run. In tests the credentials are fixtures, so the probe answers as if they
    were accepted; a test that wants the rejected path sets its own probe.
    """
    import app as A

    A.app.config["HACKERONE_CREDENTIAL_PROBE"] = lambda username, token: 200
    yield
    A.app.config.pop("HACKERONE_CREDENTIAL_PROBE", None)


@pytest.fixture(autouse=True)
def no_test_opens_a_socket(monkeypatch):
    """No test sends a request, and the run's validation stage is no exception.

    Validation re-issues a finding's own request inside the run, so a route test
    that produces a finding would otherwise reach whatever host the fixture
    names. The refusal is a state the gate already has, and a test that needs a
    particular answer replaces this one, as the validation tests do.
    """
    from engine import validation

    def refuse(request):
        return {"refused": True, "reason": "no test sends a request"}

    monkeypatch.setattr(validation, "_default_send", refuse)

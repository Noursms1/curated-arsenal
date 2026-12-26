# -*- coding: utf-8 -*-
"""Two writers, one document: neither erases the other, and a loser never wins.

The document is one JSON value that every write rewrites whole, so a plain read, change,
write loses whichever change landed between the read and the write. Every test here runs
two writers against each other rather than asserting that some mechanism exists: the
synchronisation point is the read (`AccessControl._state`), which both the old code and
this one have, so each of these tests would fail against a plain unconditional write and
passes only because the loser re-applies its change to the document as it now is.

The revision that all of this compares lives beside the document, not inside it, so the
document's own schema and version are untouched and an older build still reads it.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import BASE_DIR

from engine.access import (
    CAS_SCRIPT,
    REQUEST_PENDING,
    EVENT_PLAN_CHANGED,
    EVENT_REACTIVATED,
    EVENT_SUSPENDED,
    MAX_WRITE_ATTEMPTS,
    REVISION_SUFFIX,
    STATE_SCHEMAS,
    STATE_VERSION,
    AccessControl,
    AccessError,
    FileStateStore,
    RedisRestStateStore,
)
from engine.plans import PlanCatalogue


def _control(store):
    return AccessControl(plans=PlanCatalogue(base_dir=BASE_DIR),
                         store_factory=lambda: store, base_dir=BASE_DIR)


def _race(*controls):
    """Let every writer read before any of them writes, then run them at once.

    The hook is on the read, which every design has: without it a thread could finish
    before the other started, and the test would prove nothing.
    """
    barrier = threading.Barrier(len(controls), timeout=5)
    for control in controls:
        original = control._state
        state = {"waited": False}

        def hooked(original=original, state=state):
            result = original()
            if not state["waited"]:
                state["waited"] = True
                barrier.wait(timeout=5)
            return result

        control._state = hooked


def _run_both(first_call, second_call):
    errors = []

    def run(call):
        try:
            call()
        except BaseException as error:  # noqa: BLE001 - re-raised on the test thread
            errors.append(error)

    threads = [threading.Thread(target=run, args=(first_call,)),
               threading.Thread(target=run, args=(second_call,))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    if errors:
        raise errors[0]


def _requests(document):
    return sorted(item["email"] for item in document["requests"])


# ---------------------------------------------------------------- both changes survive
def test_two_writers_changing_different_parts_both_survive(tmp_path):
    path = tmp_path / "state.json"
    first, second = _control(FileStateStore(str(path))), _control(FileStateStore(str(path)))
    _race(first, second)

    _run_both(
        lambda: first.submit_request("Ada", "ada@example.test", "recon on domains I own", "aaa"),
        lambda: second.submit_request("Grace", "grace@example.test",
                                      "recon on domains I own", "bbb"),
    )

    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["ada@example.test", "grace@example.test"]
    assert document["version"] == STATE_VERSION


def test_a_caller_write_and_a_request_write_at_once_both_survive(tmp_path):
    """The two halves of the document: one approves, the other appends a request."""
    path = tmp_path / "state.json"
    setup = _control(FileStateStore(str(path)))
    setup.submit_request("Ada", "ada@example.test", "recon on domains I own", "aaa")
    request_id = setup.list_requests()[0]["id"]

    approving, appending = _control(FileStateStore(str(path))), _control(FileStateStore(str(path)))
    _race(approving, appending)

    _run_both(
        lambda: approving.approve(request_id, label="ada"),
        lambda: appending.submit_request("Grace", "grace@example.test",
                                         "recon on domains I own", "bbb"),
    )

    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["ada@example.test", "grace@example.test"]
    assert "ada" in [caller["label"] for caller in document["callers"]]
    assert document["requests"][0]["status"] == "approved"


def test_a_deletion_and_a_new_request_at_once_both_survive(tmp_path):
    """A delete rewrites the same document; it must not swallow a request, or be swallowed."""
    path = tmp_path / "state.json"
    setup = _control(FileStateStore(str(path)))
    setup.submit_request("Ada", "ada@example.test", "recon on domains I own", "aaa")
    doomed = setup.list_requests()[0]["id"]

    deleting, appending = _control(FileStateStore(str(path))), _control(FileStateStore(str(path)))
    _race(deleting, appending)

    _run_both(
        lambda: deleting.delete_request(doomed, actor="admin"),
        lambda: appending.submit_request("Grace", "grace@example.test",
                                         "recon on domains I own", "bbb"),
    )

    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["grace@example.test"]
    assert [item["id"] for item in document["deletions"]], "the deletion record was lost"


# ---------------------------------------------------------------- the loser is refused
def test_a_writer_that_keeps_losing_is_refused_and_writes_nothing(tmp_path):
    path = tmp_path / "state.json"
    _control(FileStateStore(str(path))).submit_request("Ada", "ada@example.test",
                                                       "recon on domains I own", "aaa")
    before = path.read_bytes()

    attempts = []

    class Losing(FileStateStore):
        def compare_and_set(self, doc, expected):
            attempts.append(int(expected or 0))
            return False

    with pytest.raises(AccessError) as refused:
        _control(Losing(str(path))).submit_request("Grace", "grace@example.test",
                                                   "recon on domains I own", "bbb")

    assert refused.value.http_status == 409
    assert refused.value.reason == "state_conflict"
    assert "try this one again" in refused.value.message
    assert len(attempts) == MAX_WRITE_ATTEMPTS, attempts
    assert path.read_bytes() == before, "a refused write changed the document"


def test_the_loser_reads_again_rather_than_resending_what_it_had(tmp_path):
    """The proof that the retry re-applies: the other writer's change is in the saved doc."""
    path = tmp_path / "state.json"
    _control(FileStateStore(str(path))).submit_request("Ada", "ada@example.test",
                                                       "recon on domains I own", "aaa")
    other = _control(FileStateStore(str(path)))

    calls = []

    class Interfering(FileStateStore):
        def compare_and_set(self, doc, expected):
            calls.append(_requests(doc))
            if len(calls) == 1:
                other.submit_request("Grace", "grace@example.test",
                                     "recon on domains I own", "bbb")
                return False
            return super().compare_and_set(doc, expected)

    _control(Interfering(str(path))).submit_request("Alan", "alan@example.test",
                                                    "recon on domains I own", "ccc")

    assert calls[0] == ["ada@example.test", "alan@example.test"]
    assert calls[1] == ["ada@example.test", "alan@example.test", "grace@example.test"], \
        "the retry did not re-read: it resent the document it had already built"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["ada@example.test", "alan@example.test",
                                   "grace@example.test"]


# ---------------------------------------------------------------- the upgrade is covered
def version_four_document():
    return {
        "version": 4,
        "callers": [{"id": "cal_abc", "label": "laptop", "sha256": "a" * 64, "plan": "free",
                     "status": "active", "created_at": "2026-12-15T12:00:00.000Z",
                     "origin": "state", "account": None, "expires_at": None,
                     "declared": None, "limits": None, "rate_limit_per_minute": None}],
        "requests": [{"id": "req_1", "name": "Ada", "email": "ada@example.test",
                      "use_case": "recon on domains I own", "status": "pending",
                      "created_at": "2026-12-24T11:00:00.000Z", "decided_at": None,
                      "decided_note": None, "caller_id": None,
                      "address_hash": "0123456789abcdef"}],
        "revoked_digests": ["b" * 64],
        "deletions": [], "events": [],
    }


def test_the_upgrade_write_is_under_the_same_protection(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(version_four_document(), indent=2) + "\n", encoding="utf-8")

    first, second = _control(FileStateStore(str(path))), _control(FileStateStore(str(path)))
    _race(first, second)

    _run_both(
        lambda: first.submit_request("Grace", "grace@example.test",
                                     "recon on domains I own", "bbb"),
        lambda: second.submit_request("Alan", "alan@example.test",
                                      "recon on domains I own", "ccc"),
    )

    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["version"] == STATE_VERSION
    assert _requests(document) == ["ada@example.test", "alan@example.test",
                                   "grace@example.test"]
    assert document["callers"][0]["label"] == "laptop", "the upgrade dropped the v4 caller"


def test_a_refused_upgrade_leaves_the_document_at_version_four(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(version_four_document(), indent=2) + "\n", encoding="utf-8")
    before = path.read_bytes()

    class Losing(FileStateStore):
        def compare_and_set(self, doc, expected):
            return False

    with pytest.raises(AccessError):
        _control(Losing(str(path))).submit_request("Grace", "grace@example.test",
                                                   "recon on domains I own", "bbb")

    assert path.read_bytes() == before
    assert json.loads(before.decode("utf-8"))["version"] == 4


# ---------------------------------------------------------------- the revision is outside
def test_the_revision_lives_beside_the_document_and_not_inside_it(tmp_path):
    """The document's own shape is untouched, so an older build still reads it."""
    path = tmp_path / "state.json"
    _control(FileStateStore(str(path))).submit_request("Ada", "ada@example.test",
                                                       "recon on domains I own", "aaa")

    document = json.loads(path.read_text(encoding="utf-8"))
    assert sorted(document) == sorted(STATE_SCHEMAS[STATE_VERSION]
                                      + ("version", "settings"))
    sidecar = path.with_name(path.name + ".revision")
    assert sidecar.exists()
    assert json.loads(sidecar.read_text())["revision"] == 1


# ---------------------------------------------------------------- the store production uses
class StubRedis:
    """The Redis REST API, as far as this store uses it, with real CAS semantics.

    It is a stub rather than the service, but the comparison and the write happen in one
    handler call under one lock, which is the property the Lua script has in Redis.
    """

    def __init__(self, refuse_swap=False):
        self.document = None
        self.revision = 0
        self.commands = []
        self.refuse_swap = refuse_swap
        self.lock = threading.Lock()
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                command = json.loads(self.rfile.read(length).decode())
                stub.commands.append(command)
                with stub.lock:
                    answer = stub.answer(command)
                payload = json.dumps({"result": answer}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_port

    def answer(self, command):
        name = command[0]
        if name == "MGET":
            return [self.document, str(self.revision) if self.revision else None]
        if name == "GET":
            return self.document
        if name == "SET":
            self.document = command[2]
            return "OK"
        if name == "EVAL":
            if self.refuse_swap or str(self.revision) != command[5]:
                return 0
            self.document = command[6]
            self.revision += 1
            return 1
        if name == "HGETALL":
            return []
        if name == "HSET":
            return 1
        return None

    def close(self):
        self.server.shutdown()

    def store(self):
        return RedisRestStateStore(self.url, "token", prefix="arsenal:access:v1")


def test_two_writers_over_the_redis_store_both_survive():
    """The store the deployment actually uses, with two writers against each other."""
    stub = StubRedis()
    try:
        first, second = _control(stub.store()), _control(stub.store())
        _race(first, second)
        _run_both(
            lambda: first.submit_request("Ada", "ada@example.test",
                                         "recon on domains I own", "aaa"),
            lambda: second.submit_request("Grace", "grace@example.test",
                                          "recon on domains I own", "bbb"),
        )
        document = json.loads(stub.document)
    finally:
        stub.close()

    assert _requests(document) == ["ada@example.test", "grace@example.test"]
    assert document["version"] == STATE_VERSION
    assert stub.revision == 2, "two writes, two revisions"


def test_a_refused_swap_over_the_redis_store_writes_nothing():
    stub = StubRedis(refuse_swap=True)
    try:
        control = _control(stub.store())
        with pytest.raises(AccessError) as refused:
            control.submit_request("Ada", "ada@example.test", "recon on domains I own", "aaa")
        document = stub.document
    finally:
        stub.close()

    assert refused.value.reason == "state_conflict"
    assert document is None, "a refused swap wrote the document anyway"


def test_the_swap_is_one_command_with_the_revision_the_writer_read():
    """Protocol, not behaviour: what the REST store sends when it saves."""
    stub = StubRedis()
    try:
        stub.revision = 7
        store = stub.store()
        assert store.compare_and_set({"version": 4}, 7) is True
    finally:
        stub.close()

    command = [item for item in stub.commands if item[0] == "EVAL"][0]
    assert command[1] == CAS_SCRIPT
    assert command[2] == "2"
    assert command[3] == "arsenal:access:v1:state"
    assert command[4] == "arsenal:access:v1:state" + REVISION_SUFFIX
    assert command[5] == "7"
    assert json.loads(command[6]) == {"version": 4}


# ---------------------------------------------------------------- a caller change and its event
def _a_caller(path):
    """One approved caller, ready to be suspended."""
    control = _control(FileStateStore(str(path)))
    control.submit_request("Ada", "ada@example.test", "recon on domains I own", "aaa")
    caller, _key = control.approve(control.list_requests()[0]["id"], label="ada")
    return caller["id"]


class CountingFileStore(FileStateStore):
    def __init__(self, path):
        super().__init__(str(path))
        self.swaps = 0

    def compare_and_set(self, doc, expected):
        self.swaps += 1
        return super().compare_and_set(doc, expected)


def test_a_suspend_writes_the_caller_and_its_event_in_one_save(tmp_path):
    """The change and the record of it land together, or neither does."""
    path = tmp_path / "state.json"
    caller_id = _a_caller(path)

    store = CountingFileStore(path)
    _control(store).suspend(caller_id)

    assert store.swaps == 1, "the caller change and its event were written separately"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert [caller["status"] for caller in document["callers"] if caller["label"] == "ada"] \
        == ["suspended"]
    assert [event["action"] for event in document["events"]].count(EVENT_SUSPENDED) == 1


def test_a_refused_suspend_records_no_event_and_leaves_the_caller_alone(tmp_path):
    """A conflict must not leave a suspended caller with no record of who did it."""
    path = tmp_path / "state.json"
    caller_id = _a_caller(path)
    before = path.read_bytes()

    class Losing(FileStateStore):
        def compare_and_set(self, doc, expected):
            return False

    with pytest.raises(AccessError) as refused:
        _control(Losing(str(path))).suspend(caller_id)

    assert refused.value.http_status == 409
    assert refused.value.reason == "state_conflict"
    assert path.read_bytes() == before
    document = json.loads(before.decode("utf-8"))
    assert [caller["status"] for caller in document["callers"] if caller["label"] == "ada"] \
        == ["active"]
    assert EVENT_SUSPENDED not in [event["action"] for event in document["events"]]


def test_a_suspend_racing_another_write_leaves_both_and_one_event(tmp_path):
    path = tmp_path / "state.json"
    caller_id = _a_caller(path)

    suspending, appending = _control(FileStateStore(str(path))), _control(FileStateStore(str(path)))
    _race(suspending, appending)

    _run_both(
        lambda: suspending.suspend(caller_id),
        lambda: appending.submit_request("Grace", "grace@example.test",
                                         "recon on domains I own", "bbb"),
    )

    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["ada@example.test", "grace@example.test"]
    assert [caller["status"] for caller in document["callers"] if caller["label"] == "ada"] \
        == ["suspended"]
    assert [event["action"] for event in document["events"]].count(EVENT_SUSPENDED) == 1, \
        "the event was lost, or written twice"


def test_a_reactivate_racing_another_write_leaves_both(tmp_path):
    path = tmp_path / "state.json"
    caller_id = _a_caller(path)
    _control(FileStateStore(str(path))).suspend(caller_id)

    reactivating, appending = _control(FileStateStore(str(path))), _control(FileStateStore(str(path)))
    _race(reactivating, appending)

    _run_both(
        lambda: reactivating.reactivate(caller_id),
        lambda: appending.submit_request("Grace", "grace@example.test",
                                         "recon on domains I own", "bbb"),
    )

    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["ada@example.test", "grace@example.test"]
    assert [caller["status"] for caller in document["callers"] if caller["label"] == "ada"] \
        == ["active"]
    actions = [event["action"] for event in document["events"]]
    assert actions.count(EVENT_REACTIVATED) == 1 and actions.count(EVENT_SUSPENDED) == 1


def test_a_plan_change_writes_one_save_and_one_event(tmp_path):
    path = tmp_path / "state.json"
    caller_id = _a_caller(path)

    store = CountingFileStore(path)
    _control(store).set_plan(caller_id, "pro")

    assert store.swaps == 1
    document = json.loads(path.read_text(encoding="utf-8"))
    assert [event["action"] for event in document["events"]].count(EVENT_PLAN_CHANGED) == 1


# ---------------------------------------------------------------- nobody is left uncovered
def test_every_public_writer_is_under_the_same_protection():
    """A public method that reaches the document must go through the retry, not around it.

    The list is asserted literally rather than counted, so a new write path fails this
    test until somebody decides which side of the protection it belongs on.
    """
    import inspect

    import engine.access as module

    writers = set()
    for name in dir(module.AccessControl):
        if name.startswith("_"):
            continue
        method = getattr(module.AccessControl, name)
        if not callable(method):
            continue
        try:
            source = inspect.getsource(method)
        except (OSError, TypeError):  # pragma: no cover - a method without source
            continue
        if "_save(" in source or "_change_caller(" in source:
            writers.add(name)

    assert writers == {
        "add_invitation", "approve", "claim_invitation", "clear_limits", "create_invitation",
        "delete_caller", "delete_request", "migrate_null_limits", "reactivate",
        "record_notification", "redeem_invitation", "reissue", "reject",
        "replace_invitation", "request_from_invitation", "set_limits", "set_plan",
        "set_setting", "submit_request", "suppress", "suspend", "update_invitation",
    }, writers
    for name in writers:
        method = getattr(module.AccessControl, name)
        assert getattr(method, "__wrapped__", None) is not None, \
            "%s reaches the document without the retry and the named refusal" % name


def test_a_conflict_reaches_a_caller_through_a_route(access_client, access, monkeypatch,
                                                     tmp_path):
    """The refusal a client actually sees: 409 with a code the enum knows and a reason."""
    class Losing(FileStateStore):
        def compare_and_set(self, doc, expected):
            return False

    losing = Losing(str(tmp_path / "state.json"))
    monkeypatch.setattr(type(access), "store", property(lambda self: losing))

    response = access_client.post("/api/access/request",
                                  json={"name": "Ada", "email": "ada@example.test",
                                        "use_case": "recon on domains I own"})

    assert response.status_code == 409, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "state_conflict"
    assert error["detail"]["reason"] == "state_conflict"
    assert "try this one again" in error["message"]


def test_a_missing_document_does_not_lose_a_race_against_its_own_revision(tmp_path):
    """A document that was removed leaves its revision behind; the first write must land."""
    path = tmp_path / "state.json"
    control = _control(FileStateStore(str(path)))
    control.submit_request("Ada", "ada@example.test", "recon on domains I own", "aaa")
    assert json.loads(path.with_name(path.name + ".revision").read_text())["revision"] == 1

    path.unlink()          # the document goes; the revision beside it does not

    control = _control(FileStateStore(str(path)))
    control.submit_request("Grace", "grace@example.test", "recon on domains I own", "bbb")

    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["grace@example.test"]


class _SkewingStore(FileStateStore):
    """A writer lands between the two reads a writer makes, the way a real one can.

    It is the interleaving that matters, not the clock: the store writes the document
    first, then lets another writer move the revision and write, and only then reports
    the revision it is asked for.
    """

    def __init__(self, path):
        super().__init__(path)
        self.skewed = False

    def load_doc(self):
        document = super().load_doc()
        if not self.skewed:
            self.skewed = True
            other = FileStateStore(self.path)
            fresh, revision = other.load_with_revision()
            fresh.setdefault("requests", []).append({
                "id": "req_skew", "name": "Grace", "email": "grace@example.test",
                "use_case": "recon on domains I own", "status": REQUEST_PENDING,
                "created_at": "2026-01-01T00:00:01Z",
            })
            assert other.compare_and_set(fresh, revision)
        return document


def test_a_write_does_not_pair_an_old_document_with_a_new_revision(tmp_path):
    """The revision is read before the document, so a change that lands between the two
    reads is refused rather than written over."""
    path = tmp_path / "state.json"
    _a_caller(path)

    skewing = _control(_SkewingStore(str(path)))
    skewing.submit_request("Omar", "omar@example.test", "recon on domains I own", "ccc")

    document = json.loads(path.read_text(encoding="utf-8"))
    assert _requests(document) == ["ada@example.test", "grace@example.test", "omar@example.test"]

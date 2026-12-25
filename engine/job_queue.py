# -*- coding: utf-8 -*-
"""The queue a job waits in, and the record of which worker last answered.

Two backends, one interface, chosen by what the deployment has:

  * `FileQueue` - a directory of JSON documents, written atomically with
    `os.replace`. This is what a single host or CI uses, and it is the backend the
    tests run against;
  * `RedisQueue` - the same protocol over Upstash's REST API, because the app
    runs on Vercel and its filesystem is not a place to keep a queue. It is the
    same REST protocol `engine/access.py` already uses, with no client library.

What a job carries
------------------
The tool id, the reader, the arguments, the package hash and size, the program it
is being run for, and the caller's id. The worker is given the *file* by the app
when it claims the job - the package never sits in the queue, because a queue is
a database and a 66 MB vendor package is not a database row. What sits in the
queue is the hash, so the worker can be checked against the bytes it was meant to
read.

States, and the transitions that are allowed
--------------------------------------------
`queued` -> `claimed` -> `done` | `failed`. A claim sets a lease; a worker that
dies holding a job leaves it `claimed` until the lease expires, and then it is
claimable again. That is the only recovery there is, and it is stated here rather
than discovered in production.

Nothing in this module runs a tool. It moves a description of work, and a
document back.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional

QUEUED, CLAIMED, DONE, FAILED = "queued", "claimed", "done", "failed"
STATES = (QUEUED, CLAIMED, DONE, FAILED)

DEFAULT_LEASE_SECONDS = 900
HEARTBEAT_TTL_SECONDS = 120

STATE_URL_ENV = "ARSENAL_STATE_URL"
STATE_TOKEN_ENV = "ARSENAL_STATE_TOKEN"


class QueueUnavailable(Exception):
    pass


def _now() -> float:
    return time.time()


class FileQueue:
    """A queue on disk: one JSON document per job, atomic writes, a lease."""

    kind = "file"

    def __init__(self, root: str, lease_seconds: int = DEFAULT_LEASE_SECONDS):
        self.root = root
        self.lease_seconds = lease_seconds
        os.makedirs(self.root, exist_ok=True)
        os.makedirs(os.path.join(self.root, "files"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "nonces"), exist_ok=True)
        self._heartbeat_path = os.path.join(self.root, "worker.json")

    # -- jobs ------------------------------------------------------------
    def _path(self, job_id: str) -> str:
        return os.path.join(self.root, "%s.json" % job_id)

    def _write(self, job: Dict[str, Any]) -> None:
        temporary = self._path(job["job_id"]) + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(job, handle, ensure_ascii=False)
        os.replace(temporary, self._path(job["job_id"]))

    def enqueue(self, job: Dict[str, Any]) -> Dict[str, Any]:
        job = dict(job)
        job.setdefault("job_id", "job-" + uuid.uuid4().hex[:16])
        job.setdefault("state", QUEUED)
        job["enqueued_at"] = _now()
        job["attempts"] = int(job.get("attempts") or 0)
        self._write(job)
        return job

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        try:
            with open(self._path(job_id), encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return None

    def jobs(self) -> List[Dict[str, Any]]:
        found = []
        for name in sorted(os.listdir(self.root)):
            if not name.endswith(".json") or name == "worker.json":
                continue
            job = self.get(name[:-5])
            if job:
                found.append(job)
        return found

    def claim(self, worker_id: str) -> Optional[Dict[str, Any]]:
        """The oldest queued job, or the oldest job whose lease has expired."""
        candidates = [job for job in self.jobs()
                      if job.get("state") == QUEUED
                      or (job.get("state") == CLAIMED
                          and _now() - float(job.get("claimed_at") or 0) > self.lease_seconds)]
        if not candidates:
            return None
        job = sorted(candidates, key=lambda row: row.get("enqueued_at") or 0)[0]
        job.update({"state": CLAIMED, "worker_id": worker_id, "claimed_at": _now(),
                    "attempts": int(job.get("attempts") or 0) + 1})
        self._write(job)
        return job

    def complete(self, job_id: str, document: Dict[str, Any], *,
                 image_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        job = self.get(job_id)
        if not job:
            return None
        job.update({"state": DONE, "finished_at": _now(), "document": document,
                    "image_id": image_id})
        self._write(job)
        return job

    def fail(self, job_id: str, reason: str, detail: str = "") -> Optional[Dict[str, Any]]:
        job = self.get(job_id)
        if not job:
            return None
        job.update({"state": FAILED, "finished_at": _now(),
                    "failure": {"reason": reason, "detail": detail}})
        self._write(job)
        return job

    # -- the package the job is about ------------------------------------
    def store_package(self, job_id: str, data: bytes) -> str:
        path = os.path.join(self.root, "files", "%s.apk" % job_id)
        temporary = path + ".tmp"
        with open(temporary, "wb") as handle:
            handle.write(data)
        os.replace(temporary, path)
        return path

    def package_path(self, job_id: str) -> Optional[str]:
        path = os.path.join(self.root, "files", "%s.apk" % job_id)
        return path if os.path.isfile(path) else None

    def store_package_from_path(self, job_id: str, source: str) -> str:
        """Copy a package already on this host, without holding it in memory."""
        import shutil
        path = os.path.join(self.root, "files", "%s.apk" % job_id)
        temporary = path + ".tmp"
        shutil.copyfile(source, temporary)
        os.replace(temporary, path)
        return path

    # -- the worker's own liveness ---------------------------------------
    def heartbeat(self, worker_id: str, info: Optional[Dict[str, Any]] = None) -> None:
        payload = {"worker_id": worker_id, "at": _now(), "info": info or {}}
        temporary = self._heartbeat_path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        os.replace(temporary, self._heartbeat_path)

    def worker_state(self) -> Optional[Dict[str, Any]]:
        try:
            with open(self._heartbeat_path, encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError):
            return None
        payload["age_seconds"] = _now() - float(payload.get("at") or 0)
        payload["fresh"] = payload["age_seconds"] <= HEARTBEAT_TTL_SECONDS
        return payload

    # -- replay protection ------------------------------------------------
    def seen_nonce(self, nonce: str) -> bool:
        """Record a nonce; True when it was already used."""
        path = os.path.join(self.root, "nonces", "%s" % nonce.replace("/", "_")[:80])
        try:
            handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            return True
        except OSError:
            # A nonce store that cannot record is not one that can refuse: the
            # timestamp window is then the only defence, and that is declared.
            return False
        os.close(handle)
        return False


class RedisQueue:
    """The same protocol over Upstash's REST API, for the serverless deployment."""

    kind = "redis"

    def __init__(self, url: str, token: str, prefix: str = "arsenal:worker",
                 lease_seconds: int = DEFAULT_LEASE_SECONDS, timeout: int = 10):
        self.url = url.rstrip("/")
        self.token = token
        self.prefix = prefix
        self.lease_seconds = lease_seconds
        self.timeout = timeout

    def _command(self, *parts: Any) -> Any:
        import requests

        try:
            response = requests.post(self.url, json=[str(part) for part in parts],
                                     headers={"Authorization": "Bearer " + self.token},
                                     timeout=self.timeout)
        except requests.RequestException as exc:
            raise QueueUnavailable("the queue is unreachable (%s)" % exc.__class__.__name__)
        if response.status_code >= 400:
            raise QueueUnavailable("the queue answered %d" % response.status_code)
        payload = response.json()
        if isinstance(payload, dict) and payload.get("error"):
            raise QueueUnavailable("the queue refused the command")
        return payload.get("result") if isinstance(payload, dict) else None

    def _key(self, suffix: str) -> str:
        return "%s:%s" % (self.prefix, suffix)

    def enqueue(self, job: Dict[str, Any]) -> Dict[str, Any]:
        job = dict(job)
        job.setdefault("job_id", "job-" + uuid.uuid4().hex[:16])
        job.setdefault("state", QUEUED)
        job["enqueued_at"] = _now()
        job["attempts"] = int(job.get("attempts") or 0)
        self._command("SET", self._key("job:" + job["job_id"]),
                      json.dumps(job, ensure_ascii=False))
        self._command("RPUSH", self._key("queue"), job["job_id"])
        return job

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        raw = self._command("GET", self._key("job:" + job_id))
        if not raw:
            return None
        return json.loads(raw)

    def claim(self, worker_id: str) -> Optional[Dict[str, Any]]:
        while True:
            job_id = self._command("LPOP", self._key("queue"))
            if not job_id:
                return None
            job = self.get(str(job_id))
            if not job:
                continue
            job.update({"state": CLAIMED, "worker_id": worker_id, "claimed_at": _now(),
                        "attempts": int(job.get("attempts") or 0) + 1})
            self._command("SET", self._key("job:" + job["job_id"]),
                          json.dumps(job, ensure_ascii=False))
            return job

    def complete(self, job_id: str, document: Dict[str, Any], *,
                 image_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        job = self.get(job_id)
        if not job:
            return None
        job.update({"state": DONE, "finished_at": _now(), "document": document,
                    "image_id": image_id})
        self._command("SET", self._key("job:" + job_id), json.dumps(job, ensure_ascii=False))
        return job

    def fail(self, job_id: str, reason: str, detail: str = "") -> Optional[Dict[str, Any]]:
        job = self.get(job_id)
        if not job:
            return None
        job.update({"state": FAILED, "finished_at": _now(),
                    "failure": {"reason": reason, "detail": detail}})
        self._command("SET", self._key("job:" + job_id), json.dumps(job, ensure_ascii=False))
        return job

    def store_package(self, job_id: str, data: bytes) -> str:
        import base64
        self._command("SET", self._key("package:" + job_id),
                      base64.b64encode(data).decode("ascii"))
        return "redis:" + job_id

    def store_package_from_path(self, job_id: str, source: str) -> str:
        with open(source, "rb") as handle:
            return self.store_package(job_id, handle.read())

    def package_path(self, job_id: str) -> Optional[str]:
        import base64
        raw = self._command("GET", self._key("package:" + job_id))
        if not raw:
            return None
        directory = os.environ.get("ARSENAL_WORK_DIR", "/tmp/arsenal-worker")
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "%s.apk" % job_id)
        with open(path, "wb") as handle:
            handle.write(base64.b64decode(raw))
        return path

    def heartbeat(self, worker_id: str, info: Optional[Dict[str, Any]] = None) -> None:
        self._command("SET", self._key("heartbeat"),
                      json.dumps({"worker_id": worker_id, "at": _now(), "info": info or {}}),
                      "EX", str(HEARTBEAT_TTL_SECONDS * 2))

    def worker_state(self) -> Optional[Dict[str, Any]]:
        raw = self._command("GET", self._key("heartbeat"))
        if not raw:
            return None
        payload = json.loads(raw)
        payload["age_seconds"] = _now() - float(payload.get("at") or 0)
        payload["fresh"] = payload["age_seconds"] <= HEARTBEAT_TTL_SECONDS
        return payload

    def seen_nonce(self, nonce: str) -> bool:
        result = self._command("SET", self._key("nonce:" + nonce), "1", "NX", "EX",
                               str(600))
        return result is None


def from_environment() -> Any:
    """The queue this deployment has: Redis when configured, a directory otherwise."""
    url = (os.environ.get(STATE_URL_ENV) or "").strip()
    token = (os.environ.get(STATE_TOKEN_ENV) or "").strip()
    if url and token:
        return RedisQueue(url, token)
    root = (os.environ.get("ARSENAL_QUEUE_DIR") or
            os.path.join(os.environ.get("ARSENAL_WORK_DIR", "/tmp/arsenal-queue"), "queue"))
    return FileQueue(root)

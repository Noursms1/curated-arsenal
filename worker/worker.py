#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The execution worker: the machine that holds the container engine.

What it is, and what it is not
------------------------------
It is the only place a job runs. The public app keeps the UI, the keys, the gate
and the record; the worker keeps the daemon. It has no public surface: it opens no
port, it listens on nothing, and it reaches out to the app over a signed request
that the app answers. Nothing on the internet can call it, because it does not
answer.

One loop, five steps
--------------------
1. sign a `claim` and ask the app for work;
2. if there is a job, fetch the package the job names, and check its sha256
   against the hash the job carries - a worker that runs the wrong bytes and says
   so is worse than one that refuses;
3. run the same command the app would have run locally: the tool's own script,
   with the tool's own engine, which is what puts the container boundary in place;
4. post the document, the image id and the timings back, signed;
5. heartbeat, so the app knows the worker is alive and can offer the container
   tools again.

What is ephemeral, and what is capped
-------------------------------------
The container is the ephemeral environment: `--rm`, no network, a read-only root,
a bounded tmpfs, dropped capabilities, and the tool's own memory and pid caps. The
worker adds nothing to that boundary and takes nothing from it - it runs the same
engine module the app would. The job's package is written to a per-job directory
and removed when the job ends, whatever the ending was.

Egress, and the switch
----------------------
The container has none: `--network none` is part of the boundary, so a run cannot
call out. The worker's own egress is the app and nothing else in the design, and
`ARSENAL_EGRESS_PROXY` is the switch: when it is set, the worker sends its own
requests through it and logs every one to `ARSENAL_EGRESS_LOG`, so what the worker
talked to is a file a person can read. Unset, the worker talks to the app directly
and the log records that no proxy was in use.

Usage:
    ARSENAL_WORKER_SECRET=... python worker/worker.py --app-url http://127.0.0.1:5000
    ... --once            # one claim, then exit (this is what CI runs)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from engine import worker_protocol as protocol  # noqa: E402

DEFAULT_INTERVAL = 5
RUN_TIMEOUT = 1800


def _log(path: str, line: str) -> None:
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), line))
    except OSError:
        pass


class Worker:
    def __init__(self, app_url: str, worker_id: str, *, secret: str,
                 proxy: str = "", egress_log: str = "", work_root: str = ""):
        self.app_url = app_url.rstrip("/")
        self.worker_id = worker_id
        self.secret = secret
        self.proxy = proxy
        self.egress_log = egress_log
        self.work_root = work_root or tempfile.mkdtemp(prefix="arsenal-worker-")

    # -- the channel ------------------------------------------------------
    def _call(self, method: str, path: str, body: bytes = b"") -> tuple:
        headers = protocol.headers(method, path, body, worker_id=self.worker_id,
                                   key=self.secret)
        url = self.app_url + path
        _log(self.egress_log, "%s %s%s bytes=%d" % (
            method, url, " via-proxy=%s" % self.proxy if self.proxy else "", len(body)))
        request = urllib.request.Request(url, data=body if method != "GET" else None,
                                         headers=headers, method=method)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy})
            if self.proxy else urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=60) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except urllib.error.URLError as exc:
            return 0, json.dumps({"error": str(exc)}).encode()

    # -- the loop ---------------------------------------------------------
    def claim(self):
        status, raw = self._call("POST", "/api/worker/claim", b"{}")
        if status == 204:
            return None
        if status != 200:
            raise RuntimeError("claim answered %s: %s" % (status, raw[:200]))
        return json.loads(raw.decode("utf-8"))

    def fetch_package(self, job):
        status, raw = self._call("GET", "/api/worker/package/%s" % job["job_id"])
        if status != 200:
            raise RuntimeError("package answered %s" % status)
        digest = hashlib.sha256(raw).hexdigest()
        if job.get("package_sha256") and digest != job["package_sha256"]:
            raise RuntimeError("the package the app served is not the package the job names: "
                               "%s != %s" % (digest, job["package_sha256"]))
        directory = os.path.join(self.work_root, job["job_id"])
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "package.apk")
        with open(path, "wb") as handle:
            handle.write(raw)
        return path, digest

    def run_job(self, job, package_path):
        script = os.path.join(_ROOT, "data", "scripts", "%s.py" % job["tool_id"])
        if not os.path.isfile(script):
            return None, {"reason": "tool_file_missing", "detail": script}
        # The app sent the argv with its own placeholder still in it; this host's
        # copy of the package is what the tool is given, and the command is the
        # tool's own script run by this interpreter.
        argv = [sys.executable, script] + [
            package_path if str(part) == "@package" else str(part)
            for part in (job.get("argv") or [])]
        env = {key: value for key, value in os.environ.items()
               if key.startswith("ARSENAL_") or key in ("PATH", "HOME", "LANG")}
        env["PYTHONPATH"] = _ROOT
        started = time.time()
        completed = subprocess.run(argv, capture_output=True, text=True,
                                   timeout=job.get("timeout") or RUN_TIMEOUT,
                                   env=env, cwd=_ROOT)
        duration = int((time.time() - started) * 1000)
        try:
            document = json.loads(completed.stdout or "{}")
        except ValueError:
            document = {"status": "failed", "error": "the tool printed no JSON",
                        "stdout_head": (completed.stdout or "")[:400]}
        document.setdefault("worker", {})
        document["worker"].update({"worker_id": self.worker_id,
                                   "duration_ms": duration,
                                   "exit_code": completed.returncode,
                                   "package": package_path,
                                   "stderr_tail": (completed.stderr or "")[-400:]})
        image_id = (document.get("results") or {}).get("image_id")
        return document, None

    def complete(self, job, document, image_id=None):
        body = json.dumps({"job_id": job["job_id"], "document": document,
                           "image_id": image_id}).encode("utf-8")
        status, raw = self._call("POST", "/api/worker/complete", body)
        return status, raw

    def fail(self, job, reason, detail=""):
        body = json.dumps({"job_id": job["job_id"], "reason": reason,
                           "detail": detail}).encode("utf-8")
        return self._call("POST", "/api/worker/fail", body)

    def heartbeat(self, info=None):
        body = json.dumps({"worker_id": self.worker_id, "info": info or {}}).encode("utf-8")
        return self._call("POST", "/api/worker/heartbeat", body)

    def once(self) -> bool:
        """One job if there is one. Returns True when a job was run."""
        self.heartbeat({"pid": os.getpid(), "host": os.uname().nodename})
        job = self.claim()
        if not job:
            return False
        package_path = None
        try:
            package_path, _digest = self.fetch_package(job)
            document, failure = self.run_job(job, package_path)
            if failure:
                self.fail(job, failure["reason"], failure["detail"])
            else:
                image_id = (document.get("results") or {}).get("image_id")
                self.complete(job, document, image_id)
        except Exception as exc:  # noqa: BLE001 - a worker that dies holding a job must say why
            self.fail(job, "worker_error", "%s: %s" % (type(exc).__name__, exc))
        finally:
            if package_path:
                shutil.rmtree(os.path.dirname(package_path), ignore_errors=True)
        return True

    def loop(self, interval: int = DEFAULT_INTERVAL) -> None:
        while True:
            ran = self.once()
            if not ran:
                time.sleep(interval)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run Arsenal jobs inside the container engine.")
    parser.add_argument("--app-url", default=os.environ.get("ARSENAL_APP_URL", "http://127.0.0.1:5000"))
    parser.add_argument("--worker-id", default=os.environ.get("ARSENAL_WORKER_ID", "")
                        or "worker-%d" % os.getpid())
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)
    parser.add_argument("--once", action="store_true", help="one claim, then exit")
    parser.add_argument("--work-root", default=os.environ.get("ARSENAL_WORK_DIR", ""))
    args = parser.parse_args(argv)

    secret = protocol.secret()
    if not secret:
        print("ARSENAL_WORKER_SECRET is not set: there is no channel to the app.", file=sys.stderr)
        return 2
    worker = Worker(args.app_url, args.worker_id, secret=secret,
                    proxy=(os.environ.get("ARSENAL_EGRESS_PROXY") or "").strip(),
                    egress_log=(os.environ.get("ARSENAL_EGRESS_LOG") or "").strip(),
                    work_root=args.work_root)
    if args.once:
        ran = worker.once()
        print(json.dumps({"ran": ran}))
        return 0
    worker.loop(args.interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())

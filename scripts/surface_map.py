"""Map an API surface: what each path does when nobody is signed in.

The scanner could already say that a path answered 200. That is not a map: it
does not say whether the body carried anything, what shape the body has, which
parameters the path takes, or whether the answer means the path is open or that
the host answers everything. This module produces the row that answers those
questions from a bounded number of requests, and then ranks the rows by what
would matter if it were true.

Two rules live in the code rather than in a comment.

Values never leave the response. `shape()` emits key paths, types, nesting and
collection sizes; it has no branch that copies a value out of a body, and the
test suite feeds it a body full of values and asserts that none of them appear
anywhere in the output.

A host that shows any sign of rate limiting stops the whole host. The first 429
or `Retry-After` ends the run for that host; every remaining path is recorded as
not tested with that reason, because a row that was never asked for is a gap and
a gap that is not written down is a lie.

What the mapper does not do, on purpose: it does not send a method that changes
state. `OPTIONS` advertises which methods a path accepts, and the row records
them as advertised and unexercised. Sending a POST to a live third-party API to
see whether it is refused is a state change if it is not refused, and no scope
question in this program authorises that.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_BODY = 400_000
USER_AGENT = "curated-arsenal surface map (authorised program scope; read-only)"

# Read-only by construction. A method outside this set is never sent, whatever a
# path advertises.
READ_METHODS = ("GET", "HEAD", "OPTIONS")
STATE_CHANGING = ("POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE")

IDENTIFIER_HINTS = (
    "id", "uuid", "guid", "token", "session", "device", "account", "user",
    "email", "phone", "msisdn", "imei", "username", "handle", "key", "secret",
)
PAGE_HINTS = ("page", "offset", "limit", "itemsperpage", "per_page", "cursor", "start", "count", "size")
COORDINATE_HINTS = ("lat", "lng", "lon", "latitude", "longitude", "zoom", "radius", "zoomlevel", "bbox")
PERSONAL_HINTS = (
    "email", "phone", "msisdn", "address", "birth", "gender", "name", "firstname",
    "lastname", "fullname", "avatar", "photo", "iban", "card", "ssn", "passport",
)

_INTERNAL_HOST_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:internal|local|localdomain|svc|cluster\.local)\b", re.I
)
_STACK_RE = re.compile(r"(Traceback \(most recent call last\)|\bat [\w.$]+\([\w.]+\.java:\d+\)|\bgoroutine \d+ \[)", re.I)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, not a detour: the row has to record where it points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch(url, method="GET", timeout=20, body_limit=MAX_BODY):
    """One request. Returns status, headers, body and elapsed time; never raises on 4xx/5xx."""
    started = time.time()
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
    })
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            body = resp.read(body_limit)
            return {
                "status": resp.status,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "body": body,
                "elapsed_ms": int((time.time() - started) * 1000),
            }
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(body_limit)
        except Exception:  # pragma: no cover - a refused body that cannot be read
            body = b""
        return {
            "status": exc.code,
            "headers": {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])},
            "body": body,
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    except Exception as exc:  # a transport failure is a row, not a crash
        return {
            "status": None,
            "headers": {},
            "body": b"",
            "error": "%s: %s" % (type(exc).__name__, exc),
            "elapsed_ms": int((time.time() - started) * 1000),
        }


# --------------------------------------------------------------------------- shape


def _scalar_kind(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return "unknown"


def shape(value, depth=0, max_depth=6, max_fields=60):
    """Describe a parsed body without carrying a single value out of it.

    Every branch returns names, types, nesting and sizes. There is deliberately no
    path from here to the value itself, so a caller cannot leak one by accident.
    """
    if depth >= max_depth:
        return {"kind": "truncated", "depth": depth}
    if isinstance(value, dict):
        fields = {}
        for name in list(value.keys())[:max_fields]:
            fields[str(name)] = shape(value[name], depth + 1, max_depth, max_fields)
        return {"kind": "object", "fields": fields}
    if isinstance(value, list):
        out = {"kind": "array", "len": len(value)}
        if value:
            out["of"] = shape(value[0], depth + 1, max_depth, max_fields)
        return out
    return {"kind": _scalar_kind(value)}


def _walk(shape_node, prefix=""):
    """Yield (field path, node) for every field in a shape, so hints can be checked by name."""
    if not isinstance(shape_node, dict):
        return
    for name, node in (shape_node.get("fields") or {}).items():
        path = "%s.%s" % (prefix, name) if prefix else name
        yield path, node
        for item in _walk(node, path):
            yield item
        of = node.get("of")
        if isinstance(of, dict):
            for item in _walk(of, path + "[]"):
                yield item


def _classify_name(name):
    low = name.lower().replace("_", "").replace("-", "")
    if low in ("id",) or low.endswith("id") or any(h in low for h in ("uuid", "guid", "session", "token", "device")):
        return "identifier"
    if any(h in low for h in PAGE_HINTS):
        return "page"
    if any(h in low for h in COORDINATE_HINTS):
        return "coordinate"
    return None


def shape_findings(shape_node):
    """The names in a shape that would matter if they hold somebody's record."""
    identifiers, personal = [], []
    for path, node in _walk(shape_node):
        # Only a leaf can be somebody's attribute. A container named "photos" is a
        # collection, not a personal field, and matching the hint against the whole
        # path would flag every leaf inside it.
        if isinstance(node, dict) and node.get("kind") in ("object", "array", "truncated"):
            continue
        name = path.split(".")[-1]
        low = name.lower().replace("_", "").replace("-", "")
        if any(h in low for h in PERSONAL_HINTS):
            personal.append(path)
        elif _classify_name(name) == "identifier":
            identifiers.append(path)
    return sorted(set(identifiers)), sorted(set(personal))


def body_records(shape_node):
    """How many records the body looks like it carries, without looking at one."""
    if not isinstance(shape_node, dict):
        return 0
    if shape_node.get("kind") == "array":
        return shape_node.get("len", 0)
    if shape_node.get("kind") == "object":
        fields = shape_node.get("fields") or {}
        arrays = [node for node in fields.values()
                  if isinstance(node, dict) and node.get("kind") == "array"]
        if arrays:
            # An empty array is zero records, not one object that happens to be empty.
            return max(int(node.get("len") or 0) for node in arrays)
        return 1 if fields else 0
    return 0


# ------------------------------------------------------------------------ params


def params_of(url):
    """Parameter names a path takes, from its query string, its placeholders and its segments."""
    parsed = urllib.parse.urlsplit(url)
    names = []
    for name, _value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if name not in names:
            names.append(name)
    for name in re.findall(r"[\[{]([A-Za-z][\w-]{0,40})[\]}]", parsed.path):
        if name not in names:
            names.append(name)
    for segment in parsed.path.split("/"):
        if re.fullmatch(r"\d{2,}", segment) and "(path segment, numeric)" not in names:
            names.append("(path segment, numeric)")
        elif re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", segment, re.I):
            names.append("(path segment, uuid)")
    return names


def param_classes(names):
    out = {}
    for name in names:
        if name.startswith("(path segment"):
            out[name] = "identifier"
        else:
            out[name] = _classify_name(name) or "other"
    return out


# ------------------------------------------------------------------------- rows


def _signals(body_bytes, headers):
    """What the body itself says about its internals, without quoting it."""
    found = []
    try:
        text = body_bytes.decode("utf-8", "replace")
    except Exception:
        return found
    if _INTERNAL_HOST_RE.search(text):
        found.append("names an internal host")
    if _STACK_RE.search(text):
        found.append("carries a stack trace")
    return found


def probe_path(url, fetch_fn=fetch, timeout=20):
    """One row: what GET, HEAD and OPTIONS say, plus the shape of a JSON body."""
    row = {"url": url, "path": urllib.parse.urlsplit(url).path or "/",
           "params": param_classes(params_of(url)), "methods": {}, "budget": 0,
           "notes": []}
    for method in ("GET", "HEAD", "OPTIONS"):
        try:
            res = fetch_fn(url, method=method, timeout=timeout)
        except Exception as exc:  # a transport failure is a row, not a crash
            res = {"status": None, "headers": {}, "body": b"",
                   "error": "%s: %s" % (type(exc).__name__, exc)}
        row["budget"] += 1
        entry = {
            "status": res.get("status"),
            "bytes": len(res.get("body") or b""),
            "content_type": (res.get("headers") or {}).get("content-type"),
            "location": (res.get("headers") or {}).get("location"),
            "allow": (res.get("headers") or {}).get("allow"),
        }
        if res.get("error"):
            entry["error"] = res["error"]
        row["methods"][method] = entry
        if method == "GET":
            row["rate_limited"] = res.get("status") == 429 or "retry-after" in (res.get("headers") or {})
            row["get_body_bytes"] = res.get("body") or b""
            row["get_headers"] = res.get("headers") or {}
            row["get_status"] = res.get("status")
        if row.get("rate_limited"):
            break
    allow = (row["methods"].get("OPTIONS") or {}).get("allow") or (row["methods"].get("GET") or {}).get("allow") or ""
    advertised = [m.strip().upper() for m in allow.split(",") if m.strip()]
    row["advertised_methods"] = advertised
    row["advertised_not_exercised"] = [m for m in advertised if m in STATE_CHANGING]
    if row["advertised_not_exercised"]:
        row["notes"].append("advertises %s; not sent, a state-changing method is out of scope for a read-only map"
                            % ",".join(row["advertised_not_exercised"]))

    body = row.pop("get_body_bytes", b"") or b""
    headers = row.pop("get_headers", {}) or {}
    ctype = (headers.get("content-type") or "").lower()
    parsed = None
    if body[:1] in (b"{", b"[") or "json" in ctype:
        try:
            parsed = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            parsed = None
    row["body_is_json"] = parsed is not None
    if parsed is not None:
        row["shape"] = shape(parsed)
        status = row.get("get_status")
        ok = bool(status and 200 <= status < 300)
        # An error body has fields too. Counting it as a record set is how a 401
        # becomes a "result" in a table nobody re-reads, so only a success counts.
        row["records"] = body_records(row["shape"]) if ok else 0
        if not ok:
            row["error_body_shape"] = row["shape"]
            row["shape"] = {"kind": "error-body", "status": status}
        ids, personal = shape_findings(row["shape"] if ok else row["error_body_shape"])
        row["identifier_fields"] = ids if ok else []
        row["personal_attribute_fields"] = personal if ok else []
    else:
        row["records"] = 0
        row["identifier_fields"] = []
        row["personal_attribute_fields"] = []
    row["body_signals"] = _signals(body, headers)
    row["looks_like_shell"] = (not row["body_is_json"] and "html" in ctype)
    return row


def _readable(row, control_status, sibling_status):
    """Whether a status on this row can be read as the path's own answer."""
    status = row.get("get_status")
    if status is None:
        return "no answer: %s" % (row["methods"].get("GET", {}).get("error") or "transport failure")
    if status == control_status:
        return "indistinguishable from the control path (%s), so the status is the host's, not the path's" % status
    if status in (401, 403):
        if sibling_status in (401, 403):
            return "refused, and the sibling real path is refused too, so the refusal is the front door rather than routing"
        return "refused while a sibling real path answers differently, so the refusal is this path's"
    return "the path's own answer"


def rank(rows, control_status, sibling_status):
    """Rank by what would matter, not by what answered first."""
    scored = []
    for row in rows:
        score, why = 0, []
        status = row.get("get_status")
        if row.get("untested"):
            scored.append((0, row["path"], row, ["not tested: %s" % row["untested"]]))
            continue
        if row.get("rate_limited"):
            score += 0
            why.append("host rate limited at this row")
        if status and 200 <= status < 300:
            score += 20
            why.append("answers unauthenticated (%s)" % status)
        if row.get("records"):
            score += 40
            why.append("body carries %d record(s)" % row["records"])
        if row.get("personal_attribute_fields"):
            score += 10
            why.append("shape names a personal attribute")
        if any(k == "identifier" for k in row.get("params", {}).values()):
            score += 15
            why.append("takes an identifier-shaped parameter")
        if row.get("body_signals"):
            score += 10
            why.append("body %s" % ", ".join(row["body_signals"]))
        if status and 200 <= status < 300 and sibling_status in (401, 403):
            score += 15
            why.append("sibling refuses while this path answers")
        scored.append((score, row["path"], row, why))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [{"score": s, "path": p, "row": r, "why": w} for s, p, r, w in scored]


def map_host(host, urls, fetch_fn=fetch, pause=0.4, timeout=20, max_paths=None):
    """Map one host: controls first, then every path, stopping the host on rate limiting."""
    base = urllib.parse.urlsplit(host)
    control_url = "%s://%s%s/__surface_map_control_%s" % (
        base.scheme, base.netloc, os.path.dirname(base.path).rstrip("/"), os.urandom(6).hex()
    )
    try:
        control = fetch_fn(control_url, method="GET", timeout=timeout)
    except Exception as exc:
        control = {"status": None, "headers": {}, "body": b"",
                   "error": "%s: %s" % (type(exc).__name__, exc)}
    budget = 1
    control_status = control.get("status")
    if control_status is None:
        return {
            "host": host, "control": {"url": control_url, "status": None, "error": control.get("error")},
            "control_status": None, "sibling": None, "rows": [], "budget": budget,
            "stopped": "the control path did not answer, so no row on this host can be read",
            "ranked": [],
        }
    rows, stopped, sibling = [], None, None
    ordered = list(dict.fromkeys(urls))
    if max_paths:
        ordered = ordered[:max_paths]
    for index, url in enumerate(ordered):
        if stopped:
            rows.append({"url": url, "path": urllib.parse.urlsplit(url).path, "untested": stopped,
                         "budget": 0, "params": param_classes(params_of(url))})
            continue
        row = probe_path(url, fetch_fn=fetch_fn, timeout=timeout)
        budget += row["budget"]
        rows.append(row)
        if row.get("rate_limited"):
            stopped = "the host answered with a rate limit at this row; every later path was not asked for"
            row["notes"].append(stopped)
            continue
        if sibling is None and row.get("get_status") and row["get_status"] != control_status:
            sibling = {"url": url, "status": row["get_status"]}
        if pause and index < len(ordered) - 1:
            time.sleep(pause)
    sibling_status = (sibling or {}).get("status")
    for row in rows:
        if not row.get("untested"):
            row["readable_as"] = _readable(row, control_status, sibling_status)
    return {
        "host": host,
        "control": {"url": control_url, "status": control_status},
        "control_status": control_status,
        "sibling": sibling,
        "rows": rows,
        "budget": budget,
        "stopped": stopped,
        "ranked": rank(rows, control_status, sibling_status),
    }


# ------------------------------------------------------------------------ entry


def _urls_from_case(path, host_filter):
    data = json.load(open(path))
    urls = []
    for batch in data.get("batches") or []:
        if host_filter and host_filter not in str(batch.get("url", "")):
            continue
        refs = batch.get("references") or {}
        for value in (refs.get("absolute_urls") or []):
            if isinstance(value, str):
                urls.append(value.replace("&amp;", "&"))
        for value in (refs.get("api_paths") or []):
            if isinstance(value, dict):
                value = value.get("url") or value.get("path")
            if isinstance(value, str):
                urls.append(value.replace("&amp;", "&"))
    return [u for u in dict.fromkeys(urls) if u.startswith("http")]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", required=True, help="origin to map, for example https://api.example.org")
    parser.add_argument("--from-case", help="case file whose bundle references supply the paths")
    parser.add_argument("--batch-contains", help="only references from batches whose URL contains this")
    parser.add_argument("--paths", help="a file of URLs, one per line, instead of --from-case")
    parser.add_argument("--max-paths", type=int)
    parser.add_argument("--pause", type=float, default=0.4)
    parser.add_argument("--out")
    parser.add_argument("--write", action="store_true", help="write the map to the case file named by --out")
    args = parser.parse_args(argv)

    if args.from_case:
        urls = _urls_from_case(args.from_case, args.batch_contains or args.host.split("//")[-1])
    elif args.paths:
        urls = [line.strip() for line in open(args.paths) if line.strip().startswith("http")]
    else:
        parser.error("give --from-case or --paths")
    urls = [u for u in urls if urllib.parse.urlsplit(u).netloc == urllib.parse.urlsplit(args.host).netloc]

    result = map_host(args.host, urls, pause=args.pause, max_paths=args.max_paths)
    result["generator"] = "scripts/surface_map.py"
    result["method"] = ("read-only: GET, HEAD and OPTIONS per path, values never copied out of a body, "
                        "a control path on the same host, a sibling real path, and the host stopped on the "
                        "first rate-limit signal")
    print("host: %s" % result["host"])
    print("control: %s -> %s" % (result["control"]["url"], result["control_status"]))
    print("sibling: %s" % json.dumps(result["sibling"]))
    print("paths: %d, requests: %d%s" % (len(result["rows"]), result["budget"],
                                          "" if not result["stopped"] else " (stopped: %s)" % result["stopped"]))
    print("\nranked:")
    for item in result["ranked"]:
        row = item["row"]
        label = row.get("url", item["path"])
        print("  %3d  %-78s  %s" % (item["score"], label[:78], "; ".join(item["why"]) or "-"))
    if args.write:
        out = args.out or "cases/surface-map.json"
        json.dump(result, open(out, "w"), indent=1, sort_keys=False)
        open(out, "a").write("\n")
        print("\nwrote %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

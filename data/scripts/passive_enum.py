"""Classify a wildcard's hosts from passive sources and one root request each.

The permission this implements is narrow and is quoted in the case file that
carries the result: certificate transparency, DNS resolution, publicly published
pages, and response headers on a host's root. Nothing here guesses a path. A
request to a guessed path is already an active request, so the only request this
module can make is to "/" - there is no argument that adds a path to it.

What a row says is what a single response said: status, server header, redirect
target, title, and a classification drawn from those. The classification is a
reading of one response, not a claim about what is behind it, and the row keeps
the evidence next to the label so the label can be argued with.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "Mozilla/5.0 (compatible; curated-arsenal passive enumeration; authorised program scope)"

INTERNAL_HINTS = (
    "vpn", "jenkins", "gitlab", "jira", "confluence", "admin", "intranet", "internal",
    "staging", "stage", "dev", "test", "uat", "qa", "db", "database", "ldap", "adfs",
    "sso", "mail", "owa", "exchange", "autodiscover", "kube", "k8s", "grafana",
    "prometheus", "sonar", "nexus", "harbor", "artifactory", "jump", "bastion",
    "backup", "ci", "cd", "registry", "docker", "vault", "ansible", "smtp", "imap",
)
LOGIN_HINTS = ("login", "sign in", "signin", "log in", "sso", "okta", "authenticate", "auth0")
PARKED_HINTS = ("domain is for sale", "buy this domain", "parked", "default web page",
                "welcome to nginx", "apache2 ubuntu default page", "it works!",
                "this domain has been registered", "coming soon")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def ct_names(domain, timeout=60):
    """Names from certificate transparency. Two sources, because one of them is often down."""
    names, sources = set(), []
    certspotter = ("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names"
                   % urllib.parse.quote(domain))
    try:
        req = urllib.request.Request(certspotter, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        for row in data:
            for name in row.get("dns_names") or []:
                names.add(name)
        sources.append({"source": "certspotter", "rows": len(data), "ok": True})
    except Exception as exc:
        sources.append({"source": "certspotter", "ok": False, "error": "%s: %s" % (type(exc).__name__, exc)})

    crtsh = "https://crt.sh/?q=%s&output=json" % urllib.parse.quote("%." + domain)
    try:
        req = urllib.request.Request(crtsh, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        for row in data:
            for name in (row.get("name_value") or "").split("\n"):
                names.add(name)
        sources.append({"source": "crt.sh", "rows": len(data), "ok": True})
    except Exception as exc:
        sources.append({"source": "crt.sh", "ok": False, "error": "%s: %s" % (type(exc).__name__, exc)})

    clean = set()
    for name in names:
        name = name.strip().lower().lstrip("*.").rstrip(".")
        if re.fullmatch(r"[a-z0-9.-]+", name or "") and name.endswith(domain):
            clean.add(name)
    return sorted(clean), sources


def resolve(name, timeout=5):
    """A DNS query, not a request to the host."""
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
        return sorted({info[4][0] for info in infos}), None
    except Exception as exc:
        return [], "%s: %s" % (type(exc).__name__, exc)


def root_request(url, timeout=15, limit=60_000):
    """One request to the root of a host, and nothing else."""
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
    started = time.time()
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            body = resp.read(limit)
            return {"url": url, "status": resp.status,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": body, "elapsed_ms": int((time.time() - started) * 1000)}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(limit)
        except Exception:
            body = b""
        return {"url": url, "status": exc.code,
                "headers": {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])},
                "body": body, "elapsed_ms": int((time.time() - started) * 1000)}
    except Exception as exc:
        return {"url": url, "status": None, "headers": {}, "body": b"",
                "error": "%s: %s" % (type(exc).__name__, exc),
                "elapsed_ms": int((time.time() - started) * 1000)}


def title_of(body):
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)
    match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if not match:
        return None
    return re.sub(r"\s+", " ", match.group(1)).strip()[:160]


def classify(name, res):
    """A reading of one response. The evidence stays in the row so the reading can be argued with."""
    status = res.get("status")
    headers = res.get("headers") or {}
    title = title_of(res.get("body") or b"")
    location = headers.get("location")
    haystack = " ".join(filter(None, [title or "", location or ""])).lower()
    if status is None:
        return "no answer", "the root did not answer: %s" % (res.get("error") or "transport failure"), title, location
    if status == 429 or "retry-after" in headers:
        return "rate limited", "the host answered with a rate limit", title, location
    # An identity gate is not an open door. A redirect to Google's IAP prompt or to an
    # OAuth consent screen is the host saying "not without an account", and a first
    # version of this classifier read it as "answering", which is the mistake that turns
    # a refusal into a finding.
    if ("ssl certificate" in haystack or "certificate required" in haystack
            or (status == 400 and "client certificate" in haystack)):
        return ("client-certificate gate", "the host refuses the connection without a client certificate", title, location)
    if "iap_oauth" in haystack or "accounts.google.com/o/oauth2" in haystack or "login.microsoftonline" in haystack:
        return ("identity-gated", "the root redirects to an identity provider (%s), so nothing behind it is public"
                % (location or "a sign-in prompt"), title, location)
    # Match whole labels, not substrings. "ci" inside "concierge" and "dev" inside
    # "devonshire" are not internal infrastructure, and the first version of this
    # check called concierge-web.grab.com internal for exactly that reason.
    labels = set(name.lower().split("."))
    if any(hint in labels or any(label.startswith(hint + "-") or label.endswith("-" + hint)
                                 for label in labels) for hint in INTERNAL_HINTS):
        if 200 <= status < 300:
            return "internal-looking and answering", "the name suggests internal infrastructure and the root answered %s" % status, title, location
    if any(hint in haystack for hint in PARKED_HINTS):
        return "parked or default", "the root reads as a parking or default page", title, location
    if any(hint in haystack for hint in LOGIN_HINTS):
        return "login page", "the root reads as a sign-in page", title, location
    if status in (401, 403):
        return "refuses", "the root answered %s without credentials" % status, title, location
    if 200 <= status < 300:
        return "public application", "the root answered %s with a page" % status, title, location
    if 300 <= status < 400:
        return "redirect", "the root redirects to %s" % (location or "an unstated location"), title, location
    return "other", "the root answered %s" % status, title, location


def relabel(path):
    """Re-apply the classifier to stored evidence. No request is made; only the reading changes."""
    data = json.load(open(path))
    changed = []
    for row in data["rows"]:
        if not row.get("status") and row.get("classification") in ("does not resolve", "not tested"):
            continue
        res = {"status": row.get("status"), "headers": {}, "body": b"", "error": row.get("dns_error")}
        if row.get("location"):
            res["headers"]["location"] = row["location"]
        if row.get("server"):
            res["headers"]["server"] = row["server"]
        if row.get("title"):
            res["body"] = ("<title>%s</title>" % row["title"]).encode()
        label, why, _title, _loc = classify(row.get("name") or row.get("host"), res)
        row["gate"] = gate_of(label)
        if label != row.get("classification"):
            changed.append({"name": row.get("name") or row.get("host"), "was": row.get("classification"), "now": label})
            row["classification"] = label
            row["why"] = why
    data["relabelled"] = {"rule": "an identity-provider redirect is a gate, not an answer",
                          "changed": changed, "requests_sent": 0}
    json.dump(data, open(path, "w"), indent=1)
    open(path, "a").write("\n")
    return changed


GATE_LABELS = {
    "identity-gated": "identity provider",
    "client-certificate gate": "client certificate",
    "login page": "application login",
}


def gate_of(label):
    """The three gates mean the same thing - not without an account - and each is named."""
    return GATE_LABELS.get(label)


def run(domain, pause=0.4, max_hosts=None, timeout=15, skip=0, cache=None, out=None):
    if cache and os.path.exists(cache):
        cached = json.load(open(cache))
        names, sources = cached["names"], cached["sources"]
        sources = sources + [{"source": "cache", "ok": True, "rows": len(names)}]
    else:
        names, sources = ct_names(domain)
        if cache:
            json.dump({"names": names, "sources": sources}, open(cache, "w"))
    rows, budget, stopped = [], 0, None
    selected = names[skip:]
    if max_hosts:
        selected = selected[:max_hosts]

    def snapshot():
        """Write what has been established so far, so a stopped run is a partial map, not a loss."""
        if not out:
            return
        partial = {
            "generator": "scripts/passive_enum.py", "domain": domain, "sources": sources,
            "names_from_transparency": len(names), "skip": skip,
            "resolving": sum(1 for row in rows if row.get("addresses")),
            "requests_sent": budget, "stopped": stopped,
            "partial": len(rows) < len(names) - skip,
            "method": ("certificate transparency for names, DNS for resolution, and one request to each "
                       "resolving host's root; no path is guessed and no other request is made"),
            "rows": rows,
        }
        json.dump(partial, open(out, "w"), indent=1)
        open(out, "a").write("\n")

    for name in selected:
        addresses, error = resolve(name)
        row = {"name": name, "addresses": addresses, "requests": 0}
        if error:
            row["dns_error"] = error
        if not addresses:
            row["classification"] = "does not resolve"
            row["why"] = "no address for the name; nothing was sent to it"
            rows.append(row)
            snapshot()
            continue
        if stopped:
            row["classification"] = "not tested"
            row["why"] = stopped
            rows.append(row)
            snapshot()
            continue
        res = root_request("https://%s/" % name, timeout=timeout)
        row["requests"] = 1
        budget += 1
        if res.get("status") is None and "CERTIFICATE" in str(res.get("error", "")).upper():
            res = root_request("http://%s/" % name, timeout=timeout)
            row["requests"] = 2
            budget += 1
            row["note"] = "https failed at the certificate, so the root was asked once over http"
        label, why, title, location = classify(name, res)
        row.update({
            "gate": gate_of(label),
            "status": res.get("status"),
            "server": (res.get("headers") or {}).get("server"),
            "location": location,
            "title": title,
            "classification": label,
            "why": why,
            "elapsed_ms": res.get("elapsed_ms"),
        })
        rows.append(row)
        if label == "rate limited":
            stopped = "the run stopped on a rate-limit signal; every later host was not asked for"
        snapshot()
        if pause:
            time.sleep(pause)
    snapshot()
    return {
        "generator": "scripts/passive_enum.py",
        "domain": domain,
        "sources": sources,
        "names_from_transparency": len(names),
        "resolving": sum(1 for row in rows if row.get("addresses")),
        "requests_sent": budget,
        "stopped": stopped,
        "method": ("certificate transparency for names, DNS for resolution, and one request to each "
                   "resolving host's root; no path is guessed and no other request is made"),
        "rows": rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--domain", required=True)
    parser.add_argument("--pause", type=float, default=0.4)
    parser.add_argument("--max-hosts", type=int)
    parser.add_argument("--skip", type=int, default=0, help="continue a partial run from this index")
    parser.add_argument("--cache", help="file holding the transparency names, so a second pass does not refetch them")
    parser.add_argument("--out")
    parser.add_argument("--relabel", help="re-apply the classifier to a stored case file, making no requests")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    if args.relabel:
        changed = relabel(args.relabel)
        print("relabelled %d rows, no requests made" % len(changed))
        for item in changed:
            print("  %-45s %s -> %s" % (item["name"], item["was"], item["now"]))
        return 0
    result = run(args.domain, pause=args.pause, max_hosts=args.max_hosts, skip=args.skip,
                 cache=args.cache, out=args.out)
    print("names from transparency: %d" % result["names_from_transparency"])
    for source in result["sources"]:
        print("  %-12s %s" % (source["source"], "ok, %d rows" % source["rows"] if source.get("ok") else source.get("error")))
    print("resolving: %d, requests: %d%s" % (result["resolving"], result["requests_sent"],
                                             "" if not result["stopped"] else " (stopped: %s)" % result["stopped"]))
    buckets = {}
    for row in result["rows"]:
        buckets.setdefault(row["classification"], []).append(row["name"])
    for label in sorted(buckets):
        print("\n%s (%d)" % (label, len(buckets[label])))
        for name in buckets[label]:
            print("  %s" % name)
    if args.write:
        out = args.out or "cases/passive-enum.json"
        json.dump(result, open(out, "w"), indent=1)
        open(out, "a").write("\n")
        print("\nwrote %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

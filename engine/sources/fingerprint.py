# -*- coding: utf-8 -*-
"""Technology from headers, cookies, HTML and script paths, with the version
when the site discloses one.

The version is the part worth having and the part most often made up. Every
entry here carries the string it was read from, and an entry without a version
says so rather than guessing one from a release date. A technology named from a
cookie is named as a family only: a JSESSIONID proves a Java session, not a
version of anything.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

STEP = "fingerprint"

# Server / X-Powered-By / X-Generator values that name a product.
SERVER_PRODUCTS: Tuple[Tuple[str, str], ...] = (
    ("openresty", "OpenResty"),
    ("nginx", "nginx"),
    ("apache", "Apache HTTP Server"),
    ("microsoft-iis", "Microsoft IIS"),
    ("gunicorn", "Gunicorn"),
    ("uvicorn", "Uvicorn"),
    ("kestrel", "Kestrel"),
    ("jetty", "Jetty"),
    ("caddy", "Caddy"),
    ("litespeed", "LiteSpeed"),
    ("istio-envoy", "Istio"),
    ("envoy", "Envoy"),
    ("cloudflare", "Cloudflare"),
    ("akamaighost", "Akamai"),
    ("amazons3", "Amazon S3"),
    ("gws", "Google Web Server"),
    ("sucuri", "Sucuri"),
    ("bigip", "F5 BIG-IP"),
    ("werkzeug", "Werkzeug"),
    ("express", "Express"),
    ("php", "PHP"),
    ("asp.net", "ASP.NET"),
    ("next.js", "Next.js"),
    ("servlet", "Java Servlet"),
    ("node.js", "Node.js"),
    ("deno", "Deno"),
)

VERSION_RE = re.compile(r"([A-Za-z][A-Za-z0-9._+-]*)/(\d+(?:\.\d+){0,3}[a-z0-9]*)")

COOKIE_TELLS: Dict[str, Tuple[str, str]] = {
    "phpsessid": ("PHP", "a PHPSESSID cookie is set"),
    "laravel_session": ("Laravel", "a laravel_session cookie is set"),
    "xsrf-token": ("Laravel", "an XSRF-TOKEN cookie is set"),
    "jsessionid": ("Java", "a JSESSIONID cookie is set"),
    "asp.net_sessionid": ("ASP.NET", "an ASP.NET_SessionId cookie is set"),
    "aspnetcore": ("ASP.NET Core", "an ASP.NET Core cookie is set"),
    "csrftoken": ("Django", "a csrftoken cookie is set"),
    "sessionid": ("Django", "a sessionid cookie is set"),
    "wp-settings": ("WordPress", "a wp-settings cookie is set"),
    "wordpress_": ("WordPress", "a wordpress_ cookie is set"),
    "_shopify_s": ("Shopify", "a _shopify_s cookie is set"),
    "_shopify_y": ("Shopify", "a _shopify_y cookie is set"),
    "awsalb": ("AWS Application Load Balancer", "an AWSALB cookie is set"),
    "awsalbcors": ("AWS Application Load Balancer", "an AWSALBCORS cookie is set"),
    "__cf_bm": ("Cloudflare Bot Management", "a __cf_bm cookie is set"),
    "_abck": ("Akamai Bot Manager", "an _abck cookie is set"),
    "bm_sz": ("Akamai Bot Manager", "a bm_sz cookie is set"),
    "ak_bmsc": ("Akamai Bot Manager", "an ak_bmsc cookie is set"),
    "visid_incap": ("Imperva", "a visid_incap cookie is set"),
    "incap_ses": ("Imperva", "an incap_ses cookie is set"),
    "bigipserver": ("F5 BIG-IP", "a BIGipServer cookie is set"),
    "citrix_ns_id": ("Citrix NetScaler", "a Citrix NetScaler cookie is set"),
    "rack.session": ("Ruby Rack", "a rack.session cookie is set"),
    "_rails_session": ("Ruby on Rails", "a Rails session cookie is set"),
    "connect.sid": ("Express", "a connect.sid cookie is set"),
}

HTML_TELLS: Tuple[Tuple[str, str, str], ...] = (
    ("/_next/", "Next.js", "the page loads /_next/ assets"),
    ("__next_data__", "Next.js", "the page carries __NEXT_DATA__"),
    ("/static/js/main.", "Create React App", "the page loads a CRA bundle"),
    ("data-reactroot", "React", "the markup carries data-reactroot"),
    ("ng-version", "Angular", "the markup carries ng-version"),
    ("/wp-content/", "WordPress", "the page loads /wp-content/"),
    ("/wp-includes/", "WordPress", "the page loads /wp-includes/"),
    ("/sites/default/files/", "Drupal", "the page loads a Drupal files path"),
    ("/media/jui/", "Joomla", "the page loads Joomla's media path"),
    ("/skin/frontend/", "Magento", "the page loads a Magento skin path"),
    ("cdn.shopify.com", "Shopify", "the page loads Shopify assets"),
    ("/assets/application-", "Ruby on Rails", "the page loads a Rails asset"),
    ("__nuxt", "Nuxt", "the page carries __NUXT"),
    ("data-v-", "Vue", "the markup carries Vue scoped-style attributes"),
    ("_astro/", "Astro", "the page loads /_astro/ assets"),
    ("/_app/", "SvelteKit", "the page loads /_app/ assets"),
    ("/graphql", "GraphQL", "the page references /graphql"),
)

SCRIPT_VERSION_RE = re.compile(
    r"(?:jquery|bootstrap|angular|vue|react|handlebars|lodash|moment|axios)[-.]?"
    r"(?:min[-.])?(\d+\.\d+(?:\.\d+)?)",
    re.IGNORECASE,
)

GENERATOR_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.IGNORECASE
)


def _entry(name: str, version: Optional[str], evidence: str, source: str, kind: str) -> Dict[str, Any]:
    return {
        "name": name,
        "version": version or None,
        "evidence": evidence,
        "source": source,
        "kind": kind,
    }


def from_headers(headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """Products named by the response headers, with the version if given."""
    found: List[Dict[str, Any]] = []
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    for field in ("server", "x-powered-by", "x-generator", "x-aspnet-version", "x-aspnetmvc-version"):
        value = lowered.get(field, "")
        if not value:
            continue
        low = value.lower()
        matched = False
        for needle, product in SERVER_PRODUCTS:
            if needle not in low:
                continue
            matched = True
            version = None
            for token in VERSION_RE.finditer(value):
                if needle.split("/")[0] in token.group(1).lower():
                    version = token.group(2)
                    break
            if version is None and field in ("x-aspnet-version", "x-aspnetmvc-version"):
                version = value.strip()
            found.append(_entry(product, version, "%s: %s" % (field, value[:120]), "response headers", "header"))
        if not matched and field in ("x-powered-by", "x-generator"):
            found.append(
                _entry(value.split("/")[0][:60], None, "%s: %s" % (field, value[:120]), "response headers", "header")
            )
    return found


def from_cookies(set_cookie_headers: Iterable[str]) -> List[Dict[str, Any]]:
    """Products a cookie name proves, never a version."""
    found: List[Dict[str, Any]] = []
    names = set()
    for header in set_cookie_headers or []:
        name = str(header).split("=", 1)[0].strip()
        if name:
            names.add(name)
    for name in sorted(names):
        low = name.lower()
        for needle, (product, why) in COOKIE_TELLS.items():
            if low == needle or low.startswith(needle):
                found.append(_entry(product, None, "%s (%s)" % (why, name), "response cookies", "cookie"))
                break
    return found


def from_html(body: str, page_url: str = "") -> List[Dict[str, Any]]:
    """Products named by the markup, plus a disclosed generator version."""
    found: List[Dict[str, Any]] = []
    low = (body or "").lower()
    for needle, product, why in HTML_TELLS:
        if needle in low:
            found.append(_entry(product, None, why, page_url or "the page", "html"))
    for match in GENERATOR_RE.findall(body or ""):
        text = match.strip()
        parts = text.split()
        name = parts[0] if parts else text
        version = parts[1] if len(parts) > 1 and re.match(r"^v?\d", parts[1]) else None
        found.append(
            _entry(
                name,
                (version or "").lstrip("v") or None,
                'meta generator: "%s"' % text[:120],
                page_url or "the page",
                "html",
            )
        )
    return found


def from_script_paths(urls: Iterable[str]) -> List[Dict[str, Any]]:
    """Products and library versions read from the URLs of the loaded scripts."""
    found: List[Dict[str, Any]] = []
    for url in urls or []:
        text = str(url)
        name = (urlsplit(text).path.rsplit("/", 1)[-1] or "").lower()
        for match in SCRIPT_VERSION_RE.finditer(name):
            library = re.match(r"[a-z]+", match.group(0)).group(0)
            found.append(
                _entry(
                    library,
                    match.group(1),
                    "the script name carries the version: %s" % name[:100],
                    text,
                    "script",
                )
            )
    return found


def merge(*groups: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One entry per product, keeping the version if any source disclosed it."""
    by_name: Dict[str, Dict[str, Any]] = {}
    for group in groups:
        for item in group or []:
            name = (item.get("name") or "").strip()
            if not name:
                continue
            key = name.lower()
            entry = by_name.get(key)
            if entry is None:
                by_name[key] = dict(item)
                continue
            if not entry.get("version") and item.get("version"):
                entry["version"] = item["version"]
                entry["evidence"] = item.get("evidence") or entry.get("evidence")
                entry["source"] = item.get("source") or entry.get("source")
    return sorted(
        by_name.values(),
        key=lambda item: (0 if item.get("version") else 1, (item.get("name") or "").lower()),
    )

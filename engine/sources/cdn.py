# -*- coding: utf-8 -*-
"""The tables that turn a CNAME, a header or an ASN into a named edge.

A port scan of a Cloudflare-fronted host reports on Cloudflare, not on the
origin. That is only visible if the edge is named, so this module names it from
four independent signals and keeps the evidence for each:

    CNAME    the canonical name a host resolves through
    headers  what the edge puts on every response (cf-ray, x-amz-cf-id, ...)
    nameserver  which provider runs the zone's DNS
    ASN      which network the address lives in

No network calls here: every function takes data another module already
fetched, so the tables can be tested without a live host.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

# A canonical name ending in one of these belongs to that provider.
CNAME_SUFFIXES: Dict[str, str] = {
    "cloudflare.net": "Cloudflare",
    "cloudflare.com": "Cloudflare",
    "cloudfront.net": "Amazon CloudFront",
    "akamaiedge.net": "Akamai",
    "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai",
    "akamaitechnologies.com": "Akamai",
    "akamai.net": "Akamai",
    "akamaized.net": "Akamai",
    "fastly.net": "Fastly",
    "fastlylb.net": "Fastly",
    "fastly-edge.com": "Fastly",
    "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door",
    "trafficmanager.net": "Azure Traffic Manager",
    "azure-api.net": "Azure API Management",
    "herokudns.com": "Heroku",
    "herokussl.com": "Heroku",
    "vercel-dns.com": "Vercel",
    "vercel.app": "Vercel",
    "now.sh": "Vercel",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "ghs.googlehosted.com": "Google",
    "googlehosted.com": "Google",
    "github.io": "GitHub Pages",
    "impervadns.net": "Imperva",
    "incapdns.net": "Imperva",
    "sucuri.net": "Sucuri",
    "stackpathdns.com": "StackPath",
    "hwcdn.net": "StackPath",
    "cdn77.org": "CDN77",
    "b-cdn.net": "Bunny CDN",
    "bunnycdn.com": "Bunny CDN",
    "ddos-guard.net": "DDoS-Guard",
    "zscaler.net": "Zscaler",
    "zscalercloud.net": "Zscaler",
    "edgecastcdn.net": "Edgio",
    "systemcdn.net": "Edgio",
    "lldns.net": "Limelight",
    "alicdn.com": "Alibaba Cloud CDN",
    "kunluncan.com": "Tencent Cloud CDN",
    "tbcache.com": "Tencent Cloud CDN",
    "gcdn.co": "Gcore",
    "gcorelabs.net": "Gcore",
    "elb.amazonaws.com": "AWS ELB",
    "amazonaws.com": "AWS",
    "cloudapp.azure.com": "Azure",
    "pantheonsite.io": "Pantheon",
    "wpengine.com": "WP Engine",
    "kinsta.com": "Kinsta",
    "fly.dev": "Fly.io",
    "fly.io": "Fly.io",
    "onrender.com": "Render",
    "railway.app": "Railway",
    "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers",
    "r2.dev": "Cloudflare R2",
}

# Response headers an edge adds. Header name -> (provider, what it means).
HEADER_TELLS: Dict[str, Tuple[str, str]] = {
    "cf-ray": ("Cloudflare", "cf-ray is set on every proxied response"),
    "cf-cache-status": ("Cloudflare", "cf-cache-status reports Cloudflare's cache"),
    "cf-apo-via": ("Cloudflare", "cf-apo-via is a Cloudflare APO header"),
    "x-amz-cf-id": ("Amazon CloudFront", "x-amz-cf-id is CloudFront's request id"),
    "x-amz-cf-pop": ("Amazon CloudFront", "x-amz-cf-pop names the CloudFront point of presence"),
    "x-akamai-transformed": ("Akamai", "x-akamai-transformed is an Akamai transform header"),
    "akamai-grn": ("Akamai", "akamai-grn is Akamai's request log field"),
    "x-akamai-request-id": ("Akamai", "x-akamai-request-id is set by Akamai"),
    "x-akamai-session-info": ("Akamai", "x-akamai-session-info is set by Akamai"),
    "x-fastly-request-id": ("Fastly", "x-fastly-request-id is set by Fastly"),
    "x-served-by": ("Fastly", "x-served-by names a Fastly cache node"),
    "x-timer": ("Fastly", "x-timer is Fastly's timing header"),
    "x-vercel-id": ("Vercel", "x-vercel-id is set by Vercel's edge"),
    "x-vercel-cache": ("Vercel", "x-vercel-cache reports Vercel's cache"),
    "x-nf-request-id": ("Netlify", "x-nf-request-id is set by Netlify"),
    "x-azure-ref": ("Azure Front Door", "x-azure-ref is Azure Front Door's reference"),
    "x-msedge-ref": ("Azure Front Door", "x-msedge-ref is set by Azure's edge"),
    "x-sucuri-id": ("Sucuri", "x-sucuri-id is set by Sucuri's firewall"),
    "x-sucuri-cache": ("Sucuri", "x-sucuri-cache reports Sucuri's cache"),
    "x-iinfo": ("Imperva", "x-iinfo is set by Imperva Incapsula"),
    "x-cdn": ("CDN", "x-cdn names a content delivery provider"),
    "x-github-request-id": ("GitHub", "x-github-request-id is set by GitHub"),
    "x-amzn-requestid": ("AWS", "x-amzn-requestid is set by an AWS service"),
    "x-amz-request-id": ("AWS", "x-amz-request-id is set by an AWS service"),
    "x-cache-hits": ("Fastly", "x-cache-hits is Fastly's cache counter"),
    "x-proxy-cache": ("Proxy cache", "x-proxy-cache reports a caching proxy"),
    "x-jsd-version": ("jsDelivr", "x-jsd-version is set by jsDelivr"),
}

# Values inside Server or Via that name an edge.
SERVER_TELLS: Tuple[Tuple[str, str], ...] = (
    ("cloudflare", "Cloudflare"),
    ("akamaighost", "Akamai"),
    ("ghost", "Akamai"),
    ("cloudfront", "Amazon CloudFront"),
    ("sucuri", "Sucuri"),
    ("incapsula", "Imperva"),
    ("ddos-guard", "DDoS-Guard"),
    ("edgecast", "Edgio"),
    ("ecs (", "Edgio"),
    ("varnish", "Varnish"),
    ("bigip", "F5 BIG-IP"),
    ("zscaler", "Zscaler"),
    ("envoy", "Envoy proxy"),
    ("ats", "Apache Traffic Server"),
)

# An address in one of these networks is an edge address.
ASN_PROVIDERS: Dict[int, str] = {
    13335: "Cloudflare",
    209242: "Cloudflare",
    202623: "Cloudflare",
    16509: "Amazon AWS",
    14618: "Amazon AWS",
    8987: "Amazon AWS",
    38895: "Amazon AWS",
    20940: "Akamai",
    16625: "Akamai",
    21342: "Akamai",
    32787: "Akamai",
    54113: "Fastly",
    15169: "Google",
    396982: "Google Cloud",
    19527: "Google",
    8075: "Microsoft Azure",
    8068: "Microsoft Azure",
    12076: "Microsoft Azure",
    20446: "StackPath",
    30148: "Sucuri",
    19551: "Imperva",
    13238: "Yandex",
    60068: "CDN77",
    200325: "Gcore",
    199524: "Gcore",
    14061: "DigitalOcean",
    63949: "Akamai Linode",
    16276: "OVH",
    24940: "Hetzner",
    51167: "Contabo",
    45102: "Alibaba Cloud",
    37963: "Alibaba Cloud",
    132203: "Tencent Cloud",
    4134: "China Telecom",
}

# Nameservers, which name who runs the zone's DNS. That is not the same as who
# proxies the traffic: a Cloudflare nameserver with no cf-ray means Cloudflare
# runs the DNS and the address is the origin.
NAMESERVER_SUFFIXES: Dict[str, str] = {
    "ns.cloudflare.com": "Cloudflare",
    "awsdns": "Amazon Route 53",
    "azure-dns": "Azure DNS",
    "googledomains.com": "Google Cloud DNS",
    "google.com": "Google Cloud DNS",
    "domaincontrol.com": "GoDaddy",
    "registrar-servers.com": "Namecheap",
    "dnsimple.com": "DNSimple",
    "nsone.net": "NS1",
    "ultradns.net": "UltraDNS",
    "ultradns.com": "UltraDNS",
    "cloudns.net": "ClouDNS",
    "digitalocean.com": "DigitalOcean",
    "linode.com": "Linode",
    "vercel-dns.com": "Vercel",
    "netlify.com": "Netlify",
    "dnsmadeeasy.com": "DNS Made Easy",
    "he.net": "Hurricane Electric",
    "yandex.net": "Yandex",
}


def _match_suffix(name: str, table: Dict[str, str]) -> Optional[Tuple[str, str]]:
    value = (name or "").strip().lower().rstrip(".")
    if not value:
        return None
    for suffix, provider in table.items():
        if value == suffix or value.endswith("." + suffix):
            return provider, value
    return None


def from_cname(cnames: Iterable[str]) -> List[Dict[str, Any]]:
    """The edge a host resolves through, named from its canonical names."""
    found: List[Dict[str, Any]] = []
    for name in cnames:
        hit = _match_suffix(str(name), CNAME_SUFFIXES)
        if hit:
            provider, matched = hit
            found.append(
                {
                    "name": provider,
                    "kind": "cname",
                    "evidence": "resolves through %s" % matched,
                }
            )
    return found


def from_nameservers(nameservers: Iterable[str]) -> List[Dict[str, Any]]:
    """Who runs the zone's DNS, named from its NS records."""
    found: List[Dict[str, Any]] = []
    for name in nameservers:
        value = str(name).strip().lower().rstrip(".")
        for suffix, provider in NAMESERVER_SUFFIXES.items():
            if suffix in value:
                found.append(
                    {
                        "name": provider,
                        "kind": "nameserver",
                        "evidence": "the zone's nameserver is %s" % value,
                    }
                )
                break
    return found


def from_headers(headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """The edge named by the response headers, with the header that said so."""
    found: List[Dict[str, Any]] = []
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    for header, (provider, why) in HEADER_TELLS.items():
        if header in lowered:
            found.append(
                {
                    "name": provider,
                    "kind": "header",
                    "evidence": "%s: %s" % (header, lowered[header][:120] or why),
                }
            )
    server = lowered.get("server", "")
    via = lowered.get("via", "")
    for needle, provider in SERVER_TELLS:
        for field, value in (("server", server), ("via", via)):
            if needle in value.lower():
                found.append(
                    {
                        "name": provider,
                        "kind": "header",
                        "evidence": "%s: %s" % (field, value[:120]),
                    }
                )
    cache = lowered.get("x-cache", "")
    if "cloudfront" in cache.lower():
        found.append(
            {"name": "Amazon CloudFront", "kind": "header", "evidence": "x-cache: %s" % cache[:120]}
        )
    if "fastly" in via.lower() or "varnish" in via.lower():
        found.append(
            {"name": "Fastly", "kind": "header", "evidence": "via: %s" % via[:120]}
        )
    return found


def from_asn(asn: Any) -> Optional[Dict[str, Any]]:
    """The provider whose network an address sits in, or None."""
    try:
        number = int(asn)
    except (TypeError, ValueError):
        return None
    provider = ASN_PROVIDERS.get(number)
    if not provider:
        return None
    return {
        "name": provider,
        "kind": "asn",
        "evidence": "the address is announced by AS%s" % number,
    }


def merge(*groups: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One entry per provider, keeping every distinct piece of evidence."""
    by_name: Dict[str, Dict[str, Any]] = {}
    for group in groups:
        for item in group or []:
            name = item.get("name")
            if not name:
                continue
            entry = by_name.setdefault(
                name, {"name": name, "kinds": [], "evidence": []}
            )
            kinds = item.get("kinds")
            if not kinds:
                kinds = [item["kind"]] if item.get("kind") else []
            for kind in kinds:
                if kind and kind not in entry["kinds"]:
                    entry["kinds"].append(kind)
            texts = item.get("evidence")
            if isinstance(texts, str):
                texts = [texts]
            for text in texts or []:
                if text and text not in entry["evidence"]:
                    entry["evidence"].append(str(text))
    ordered = sorted(by_name.values(), key=lambda item: (-len(item["kinds"]), item["name"]))
    for entry in ordered:
        entry["kinds"].sort()
        entry["evidence"] = entry["evidence"][:4]
    return ordered

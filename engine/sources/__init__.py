# -*- coding: utf-8 -*-
"""Recon sources, and the rule that keeps them honest.

Every module here returns engine.sources.states.SourceOutcome records, so a
step can say which of its sources answered, which answered and had nothing,
which refused, and which were never reached. A recon step built from these
never reports a clean zero for a question no provider answered.

    states       the four states and the wording for each
    http         one client, so every source agrees on what a refusal is
    ct           subdomain discovery: two certificate-transparency sources plus
                 the host indexes that answer from a cloud egress
    dns_intel    A, AAAA, CNAME, MX, TXT, NS, and the CDN or WAF a host sits in
    cdn          the CNAME, header and ASN tables behind that naming
    asn          ASN, prefix and holder per address, without a key
    endpoints    paths, hosts and API endpoints pulled from HTML and JS bundles
    fingerprint  technology, with the version when the site discloses it
    whattotest   which of the registered tools can say anything useful, and why
"""

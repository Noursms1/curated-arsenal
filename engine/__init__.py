# -*- coding: utf-8 -*-
"""Engine package for the curated-arsenal platform.

Modules:
    contract     - the one HTTP response envelope and the canonical machine enums
    registry     - the tool registry (data/tools.json) and version resolution
    scope        - the authorised program scope allowlist (bug-bounty programs)
    security     - API key check, per-caller and per-program rate limits
    runner       - the only place a tool subprocess is started
    scan_planner - which tools to run for a given target
    recon        - the recon chain: subdomains, DNS, endpoints, technology, ASN
    sources      - the sources the recon chain reads, each reporting its own state
"""

# -*- coding: utf-8 -*-
"""A tool that found something and kept the exchange that produced it."""
import json

print(json.dumps({
    "tool": "found_with_pair",
    "status": "completed",
    "requests_sent": 2,
    "findings": [{
        "kind": "finding",
        "title": "the parameter is written back unencoded",
        "severity": "medium",
        "evidence": [
            {"kind": "request", "excerpt": "GET /?q=1 HTTP/1.1\nHost: control.example"},
            {"kind": "response", "excerpt": "HTTP/1.1 200 OK\n\n1"},
        ],
    }],
    "diagnostics": [],
}))

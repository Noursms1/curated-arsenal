# -*- coding: utf-8 -*-
"""A tool that reports a lead: a detection it cannot stand behind."""
import json

print(json.dumps({
    "tool": "tentative",
    "status": "completed",
    "requests_sent": 2,
    "findings": [{
        "kind": "finding",
        "title": "the response time moved",
        "severity": "medium",
        "confidence": "tentative",
        "evidence": [
            {"kind": "request", "excerpt": "GET /?q=1 HTTP/1.1\nHost: control.example"},
            {"kind": "response", "excerpt": "HTTP/1.1 200 OK\n\n1"},
        ],
    }],
    "diagnostics": [],
}))

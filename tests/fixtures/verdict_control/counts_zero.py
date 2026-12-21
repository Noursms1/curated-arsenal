# -*- coding: utf-8 -*-
"""A tool that installed the counter and sent nothing.

The number is measured and the number is zero. A run that counted zero is not a
run that looked, so this must come out not-checked even though its output is
shaped exactly like a clean result.
"""
import json
import os
import sys

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "..", "..", "data", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import _contract  # noqa: E402

_contract.count_requests()

print(json.dumps({
    "tool": "counts_zero",
    "status": "completed",
    "findings": [],
    "diagnostics": [],
    "requests_sent": _contract.requests_sent(),
}))

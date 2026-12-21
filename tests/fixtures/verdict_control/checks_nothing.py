# -*- coding: utf-8 -*-
"""A tool that reports a clean result while examining nothing.

It prints the same empty finding list a real clean run prints, and no count of
anything it read. Read without a verdict layer, this is "the target is clean".
It must come out not-checked.
"""
import json

print(json.dumps({
    "tool": "checks_nothing",
    "status": "completed",
    "summary": "No findings.",
    "findings": [],
    "diagnostics": [],
}))

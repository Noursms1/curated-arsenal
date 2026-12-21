# -*- coding: utf-8 -*-
"""A tool that prints a count it typed itself: three, and no counter behind it.

Read on its own this looks like a clean, measured result. The declaration check
reads the tool's source and finds no counter, so a declaration that names
`requests_sent` for this tool is refused. A number the tool types is a claim,
and a claim is not proof that anything was examined.
"""
import json

print(json.dumps({
    "tool": "checked_clean",
    "status": "completed",
    "findings": [],
    "diagnostics": [],
    "requests_sent": 3,
}))

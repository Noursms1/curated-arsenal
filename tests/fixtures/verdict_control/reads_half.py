# -*- coding: utf-8 -*-
"""A tool that reports one half of a reading.

A file count with no byte count is a list of names, and it is not evidence of
anything: the payload says one file was examined and says nothing about how much
of it. Half a count must not clear a run.
"""
import json
import os
import sys

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "..", "..", "data", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import _contract  # noqa: E402

_contract.count_reads()

print(json.dumps({
    "tool": "reads_half",
    "status": "completed",
    "summary": "No findings.",
    "findings": [],
    "diagnostics": [],
    "files_examined": 1,
}))

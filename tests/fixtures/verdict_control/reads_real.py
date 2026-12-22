# -*- coding: utf-8 -*-
"""A tool that examined a file, counted what it read, and found nothing.

It sends nothing, so `requests_sent` is zero however much it examined: the
evidence is the reading. The file it reads is written by this script after the
counter is installed, and the write is not counted, which is the second thing
this fixture proves - a tool that writes a report is not examining its input by
writing.
"""
import json
import os
import sys
import tempfile

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "..", "..", "data", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import _contract  # noqa: E402

_contract.count_reads()

path = os.path.join(tempfile.gettempdir(), "reads_real_input.bin")
with open(path, "wb") as handle:
    handle.write(b"a file this check reads, and nothing in it" * 40)

with open(path, "rb") as handle:
    data = handle.read()

print(json.dumps(_contract.report(
    tool="reads_real",
    target=os.path.basename(path),
    findings=[],
    results={"bytes": len(data)},
)))

# -*- coding: utf-8 -*-
"""A tool that installs the read counter and reads nothing.

The counter is real, so the producer check passes, and both counts are zero: the
run examined no file and took no byte from one. A measured zero is not a clean
result, exactly as it is not for a run that sent no request.
"""
import json
import os
import sys

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "..", "..", "data", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import _contract  # noqa: E402

_contract.count_reads()

print(json.dumps(_contract.report(
    tool="reads_zero",
    target="nothing",
    findings=[],
    results={},
)))

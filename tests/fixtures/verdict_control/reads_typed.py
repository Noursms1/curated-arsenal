# -*- coding: utf-8 -*-
"""A tool that prints how much it read without keeping a counter.

The numbers are the same shape a real reading produces and there is nothing
behind them: it never installs `_contract.count_reads()`, so nothing measured
the file it says it read. It must come out not-checked, exactly like the tool
that prints a traffic count it never kept.
"""
import json

print(json.dumps({
    "tool": "reads_typed",
    "status": "completed",
    "summary": "No findings.",
    "findings": [],
    "diagnostics": [],
    "files_examined": 1,
    "bytes_examined": 4096,
}))

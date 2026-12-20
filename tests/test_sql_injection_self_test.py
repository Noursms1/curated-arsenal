# -*- coding: utf-8 -*-
"""The SQL injection tool's own control, run by something.

Its `--self-test` asserted a boolean signal its own handler could not produce: the
true and false payloads both answered with the same page, so the pair comparison was
zero and no finding could ever fire. Nothing ran the self-test, so the tool shipped
a control that failed its own case and nobody saw it.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts",
                    "sql_injection_error_based_time_based_boo.py")


def test_the_self_test_passes():
    done = subprocess.run([sys.executable, TOOL, "--self-test"],
                          capture_output=True, text=True, timeout=180)
    assert done.returncode == 0, done.stderr[-2000:]
    assert "boolean signal" in done.stdout, done.stdout[-2000:]
    assert "no request was made" in done.stderr


def test_the_noise_floor_is_computed_on_a_bounded_window():
    """A megabyte page must not cost minutes of CPU before a single payload is sent."""
    sys.path.insert(0, os.path.join(ROOT, "data", "scripts"))
    import importlib
    module = importlib.import_module("sql_injection_error_based_time_based_boo")
    big = "x" * 1_000_000
    assert module._bounded(big) != big
    assert len(module._bounded(big)) <= module.DIFF_WINDOW + module.DIFF_TAIL
    import time
    started = time.time()
    assert module._difference(big, big[:-1] + "y") >= 0.0
    assert time.time() - started < 5.0, "the comparison window is not bounding the work"

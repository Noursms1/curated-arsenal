# -*- coding: utf-8 -*-
"""Controls for the tools that take a string and answer offline.

These five have never been fired at anything. Each is run against an input whose
answer is known, so the control proves the tool works before anything it says
about a real target is worth reading.
"""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "data", "scripts")


def _run(script, *args):
    done = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                          capture_output=True, text=True, timeout=60)
    return done


def test_password_strength_scores_a_known_strong_password():
    done = _run("pwd_strength_analyzer1.py", "--password", "Tr0ub4dor&3xyz")
    assert done.returncode == 0, done.stderr[-300:]
    body = json.loads(done.stdout)
    assert body["length"] == 14
    assert body["score_0_4"] >= 3
    assert body["entropy_bits"] > 50


def test_password_strength_marks_a_weak_one_weak():
    done = _run("pwd_strength_analyzer1.py", "--password", "123456")
    body = json.loads(done.stdout)
    assert body["score_0_4"] <= 1


def test_hash_identifier_names_md5():
    done = _run("password_hash_identifier_hashcat_hash_mo.py",
                "5f4dcc3b5aa765d61d8327deb882cf99")
    assert "MD5" in done.stdout
    assert "hashcat -m 0" in done.stdout


def test_cidr_calculator_answers_the_network_it_was_given():
    done = _run("cidr_subnet_calculator.py", "10.0.0.0/24")
    body = json.loads(done.stdout)
    assert body["network"] == "10.0.0.0"
    assert body["broadcast"] == "10.0.0.255"
    assert body["total_hosts"] == 254


# The child reports its own peak RSS, read from its own /proc/self/status.
#
# Not `resource.getrusage(RUSAGE_SELF).ru_maxrss`: that high-water mark lives in
# the signal struct, is inherited across fork and survives exec, so a child of a
# large parent reports the parent's size. Measured here with the same child and
# the same tool: 10 MiB under a small parent, 214 MiB under a 200 MiB one. A test
# that reports the size of the pytest process instead of the tool is red on a
# loaded runner for a reason that has nothing to do with the tool.
#
# VmHWM is the peak resident set of this process's own address space, which exec
# replaces, so it starts at the interpreter's own footprint and ends at this run's
# peak. It is the tool's allocation and nothing else.
_CHILD_RSS = (
    "import runpy, sys\n"
    "def peak_kib():\n"
    "    for line in open('/proc/self/status'):\n"
    "        if line.startswith('VmHWM:'):\n"
    "            return int(line.split()[1])\n"
    "    raise SystemExit('no VmHWM in /proc/self/status')\n"
    "script, cidr = sys.argv[1:]\n"
    "base = peak_kib()\n"
    "sys.argv = [script, cidr]\n"
    "runpy.run_path(script, run_name='__main__')\n"
    "print('RSS_BASE_KIB=%d' % base)\n"
    "print('RSS_KIB=%d' % peak_kib())\n"
)

STATUS = "/proc/self/status"


def _child_peak_kib(script, cidr, timeout=30):
    """Run the script in a child, and return (output, base_kib, peak_kib).

    The peak is the child's own: see `_CHILD_RSS`.
    """
    done = subprocess.run(
        [sys.executable, "-c", _CHILD_RSS, script, cidr],
        capture_output=True, text=True,
        timeout=timeout,  # Hang guard; the peak below is the assertion.
    )
    assert done.returncode == 0, done.stderr[-300:]
    lines = done.stdout.splitlines()
    output = lines[0]
    base_kib = int(lines[1].removeprefix("RSS_BASE_KIB="))
    peak_kib = int(lines[2].removeprefix("RSS_KIB="))
    return output, base_kib, peak_kib


def test_cidr_calculator_handles_a_large_network_without_enumerating_hosts():
    if not os.access(STATUS, os.R_OK):
        pytest.skip("no %s to read the child's own peak RSS on this platform" % STATUS)
    script = os.path.join(SCRIPTS, "cidr_subnet_calculator.py")
    output, base_kib, peak_kib = _child_peak_kib(script, "10.0.0.0/8")
    body = json.loads(output)
    assert body["first_host"] == "10.0.0.1"
    assert body["last_host"] == "10.255.255.254"
    assert body["total_hosts"] == 16777214
    assert peak_kib < 64 * 1024, (
        "the /8 calculation exceeded the 64 MiB peak-RSS bound "
        "(child peak: %d KiB, before the run: %d KiB)" % (peak_kib, base_kib)
    )


def test_cidr_calculator_keeps_ipv4_small_subnet_host_semantics():
    single = json.loads(_run("cidr_subnet_calculator.py", "192.0.2.7/32").stdout)
    pair = json.loads(_run("cidr_subnet_calculator.py", "192.0.2.6/31").stdout)
    assert (single["first_host"], single["last_host"], single["total_hosts"]) == (
        "192.0.2.7", "192.0.2.7", 1,
    )
    assert (pair["first_host"], pair["last_host"], pair["total_hosts"]) == (
        "192.0.2.6", "192.0.2.7", 2,
    )


def test_cidr_calculator_keeps_ipv6_host_semantics():
    slash126 = json.loads(_run("cidr_subnet_calculator.py", "2001:db8::/126").stdout)
    slash127 = json.loads(_run("cidr_subnet_calculator.py", "2001:db8::/127").stdout)
    slash128 = json.loads(_run("cidr_subnet_calculator.py", "2001:db8::/128").stdout)
    assert (slash126["first_host"], slash126["last_host"], slash126["total_hosts"]) == (
        "2001:db8::1", "2001:db8::3", 4,
    )
    assert (slash127["first_host"], slash127["last_host"], slash127["total_hosts"]) == (
        "2001:db8::", "2001:db8::1", 2,
    )
    assert (slash128["first_host"], slash128["last_host"], slash128["total_hosts"]) == (
        "2001:db8::", "2001:db8::", 1,
    )


def test_wallet_validator_accepts_a_checksummed_address_and_refuses_a_wrong_one():
    good = json.loads(_run("wallet_address_validator.py",
                           "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").stdout)
    assert "checksum matches" in good["summary"]
    bad = json.loads(_run("wallet_address_validator.py",
                          "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").stdout)
    assert "does not match" in bad["summary"]
    assert bad["status"] == "completed"

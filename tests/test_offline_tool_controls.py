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


def test_cidr_calculator_handles_a_large_network_without_enumerating_hosts():
    done = subprocess.run(
        [sys.executable, os.path.join(SCRIPTS, "cidr_subnet_calculator.py"), "10.0.0.0/8"],
        capture_output=True, text=True, timeout=5,
    )
    assert done.returncode == 0, done.stderr[-300:]
    body = json.loads(done.stdout)
    assert body["first_host"] == "10.0.0.1"
    assert body["last_host"] == "10.255.255.254"
    assert body["total_hosts"] == 16777214


def test_cidr_calculator_keeps_ipv4_small_subnet_host_semantics():
    single = json.loads(_run("cidr_subnet_calculator.py", "192.0.2.7/32").stdout)
    pair = json.loads(_run("cidr_subnet_calculator.py", "192.0.2.6/31").stdout)
    assert (single["first_host"], single["last_host"], single["total_hosts"]) == (
        "192.0.2.7", "192.0.2.7", 1,
    )
    assert (pair["first_host"], pair["last_host"], pair["total_hosts"]) == (
        "192.0.2.6", "192.0.2.7", 2,
    )


def test_wallet_validator_accepts_a_checksummed_address_and_refuses_a_wrong_one():
    good = json.loads(_run("wallet_address_validator.py",
                           "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").stdout)
    assert "checksum matches" in good["summary"]
    bad = json.loads(_run("wallet_address_validator.py",
                          "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").stdout)
    assert "does not match" in bad["summary"]
    assert bad["status"] == "completed"

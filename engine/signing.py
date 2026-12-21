# -*- coding: utf-8 -*-
"""Signing identity, established by a documented verifier in the analysis plane.

A certificate read out of an APK's Signing Block does not prove that it is this
APK's certificate. The block can be copied from another APK and attached, and a
duplicated block is the documented case where two tools disagree about which
certificate signed what - a disagreement that has been used to get past
certificate pinning. A parser that emits a fingerprint without verifying the
signature over the whole file reports a field that looks like it passed and
checked nothing.

So Arsenal does not parse signatures and does not produce a fingerprint of its
own. The analysis plane runs `apksigner verify --verbose --print-certs`, which
is the platform's documented verifier, and sends back a proof of what it
verified:

* the hash of the file it verified, so a proof about one build cannot be
  attached to another;
* whether verification succeeded, and which schemes verified;
* the signer certificate fingerprints, and the rotation lineage where the
  verifier reports one;
* the verifier's own name and version, so the proof names what produced it.

`verify_proof` is Arsenal's side. Its first check is the one that matters: the
hash in the proof has to be the intake hash. A proof about a different build is
not a weaker proof, it is a proof of something else, and it is refused.

The parser reads only the lines apksigner is documented to print, keeps the
whole output in the proof for audit, and refuses rather than guessing when the
shape is not what it recognises.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional

PROOF_SCHEMA = "arsenal-signing-proof/1"
VERIFIER_NAME = "apksigner"
VERIFIER_TIMEOUT_SECONDS = 30
MAX_OUTPUT_BYTES = 64 * 1024

# The schemes apksigner reports, in the order it reports them. The highest
# scheme that verified is the one the identity names, because that is the
# strongest statement the verifier made about this file.
SCHEMES = ("v1", "v2", "v3", "v3.1")

VERIFIES_RE = re.compile(r"^(?P<negated>DOES NOT VERIFY|Verifies)\b", re.M)
SCHEME_RE = re.compile(
    r"^Verified using (?P<scheme>v[0-9.]+) scheme[^:]*:\s*(?P<value>true|false)\s*$",
    re.M | re.I,
)
SIGNER_COUNT_RE = re.compile(r"^Number of signers:\s*(?P<count>\d+)\s*$", re.M | re.I)
SIGNER_DIGEST_RE = re.compile(
    r"^Signer #(?P<index>\d+) certificate SHA-256 digest:\s*(?P<digest>[0-9a-fA-F]{64})\s*$",
    re.M,
)
SIGNER_DN_RE = re.compile(r"^Signer #(?P<index>\d+) certificate DN:\s*(?P<dn>.+?)\s*$", re.M)
LINEAGE_RE = re.compile(r"^.*certificate lineage.*$", re.M | re.I)
HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


class SigningError(Exception):
    """A verifier that could not run, named rather than worked around."""

    def __init__(self, code: str, message: str, http_status: int = 500):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def _highest_verified_scheme(schemes: Dict[str, bool]) -> Optional[str]:
    for scheme in reversed(SCHEMES):
        if schemes.get(scheme):
            return scheme
    return None


def parse(output: str) -> Dict[str, Any]:
    """Read apksigner's documented output. Unrecognised text is kept, not used.

    A line this parser does not recognise never becomes a field: the proof
    carries the raw output so a reader can check it, and the fields only ever
    say what the verifier is documented to have said.
    """
    verifies = None
    match = VERIFIES_RE.search(output)
    if match:
        verifies = match.group("negated").lower() == "verifies"

    schemes: Dict[str, bool] = {}
    for scheme_match in SCHEME_RE.finditer(output):
        scheme = scheme_match.group("scheme").lower()
        if scheme in SCHEMES:
            schemes[scheme] = scheme_match.group("value").lower() == "true"

    count_match = SIGNER_COUNT_RE.search(output)
    signer_count = int(count_match.group("count")) if count_match else None

    signers: List[Dict[str, Any]] = []
    for digest_match in SIGNER_DIGEST_RE.finditer(output):
        signers.append({
            "index": int(digest_match.group("index")),
            "certificate_sha256": digest_match.group("digest").lower(),
            "dn": None,
        })
    by_index = {signer["index"]: signer for signer in signers}
    for dn_match in SIGNER_DN_RE.finditer(output):
        signer = by_index.get(int(dn_match.group("index")))
        if signer is not None:
            signer["dn"] = dn_match.group("dn")
    signers.sort(key=lambda signer: signer["index"])

    rotation_lineage = None
    lineage_match = LINEAGE_RE.search(output)
    if lineage_match:
        # The verifier prints the lineage as a line carrying the certificates in
        # it. The digests on that line are the lineage; when it names the lineage
        # without digests, the line itself is what was said and is kept as text.
        rotation_lineage = {
            "digests": [digest.lower() for digest in HEX64_RE.findall(lineage_match.group(0))],
            "reported": lineage_match.group(0).strip(),
        }

    return {
        "verified": verifies,
        "schemes": schemes,
        "highest_verified_scheme": _highest_verified_scheme(schemes),
        "signer_count": signer_count,
        "signers": signers,
        "rotation_lineage": rotation_lineage,
    }


def _run(argv: List[str], *, timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False,
        )
    except OSError:
        # Not on this host, not executable, or not reachable: all the same
        # outcome, and none of them is a fingerprint Arsenal invents itself.
        raise SigningError(
            "verifier_unavailable",
            "The signing verifier %r is not on this host, so the artefact's signing "
            "identity cannot be established." % (argv[0],),
            503,
        )
    except subprocess.TimeoutExpired:
        raise SigningError(
            "verifier_timed_out",
            "The signing verifier did not finish within %ds." % timeout,
            504,
        )


def build(path: str, *, apk_sha256: str, package: Optional[str] = None,
          version_name: Optional[str] = None, version_code: Optional[Any] = None,
          apksigner: Optional[str] = None,
          timeout: int = VERIFIER_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Run the documented verifier and return the proof it produced.

    This runs in the analysis plane, next to the bytes it is verifying. The hash
    it records is the hash of the file it read, not a hash it was told.
    """
    import hashlib
    import os

    executable = apksigner or shutil.which(VERIFIER_NAME) or VERIFIER_NAME
    verify = _run([executable, "verify", "--verbose", "--print-certs", path], timeout=timeout)
    output = ((verify.stdout or "") + (verify.stderr or ""))[:MAX_OUTPUT_BYTES]
    version = _run([executable, "version"], timeout=timeout)
    verifier_version = ((version.stdout or "") + (version.stderr or "")).strip()[:200] or None

    with open(path, "rb") as handle:
        digest = hashlib.sha256()
        size = 0
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    read_sha256 = digest.hexdigest()

    parsed = parse(output)
    return {
        "schema": PROOF_SCHEMA,
        "apk_sha256": read_sha256,
        "apk_size": size,
        "expected_apk_sha256": apk_sha256,
        "package": package,
        "version_name": version_name,
        "version_code": version_code,
        "verifier": {"name": VERIFIER_NAME, "version": verifier_version},
        "exit_code": verify.returncode,
        "output": output,
        "os_path_used": os.path.basename(path),
        **parsed,
    }


def verify_proof(proof: Optional[Dict[str, Any]], record: Dict[str, Any], *,
                 required_schema: str = PROOF_SCHEMA) -> Dict[str, Any]:
    """Decide whether a proof establishes this artefact's signing identity.

    Returns an outcome, not an exception: a refusal is a result the run record
    and the bundle have to be able to state.
    """
    outcome: Dict[str, Any] = {
        "state": "cannot_determine",
        "reason": None,
        "verified": False,
        "certificate_sha256": None,
        "signers": [],
        "schemes": {},
        "highest_verified_scheme": None,
        "rotation_lineage": None,
        "verifier": None,
        "proof_apk_sha256": None,
        "intake_apk_sha256": record.get("sha256"),
    }
    if not proof:
        outcome["reason"] = "signing_not_verified"
        outcome["note"] = "no proof was supplied, so nothing established the signature"
        return outcome

    if proof.get("schema") != required_schema:
        outcome["reason"] = "proof_schema_unsupported"
        outcome["note"] = "the proof is %r, and this build reads %r" % (
            proof.get("schema"), required_schema,
        )
        return outcome

    proof_hash = (proof.get("apk_sha256") or "").lower() or None
    intake_hash = (record.get("sha256") or "").lower() or None
    outcome["proof_apk_sha256"] = proof_hash
    if proof_hash is None or intake_hash is None or proof_hash != intake_hash:
        # The proof is about a different file. That is not a weaker statement
        # about this artefact; it is a statement about something else.
        outcome["reason"] = "proof_apk_hash_mismatch"
        outcome["note"] = "the proof verified %r, and this artefact is %r" % (
            proof_hash, intake_hash,
        )
        return outcome

    if proof.get("verified") is not True:
        outcome["reason"] = "signing_not_verified"
        outcome["note"] = "the verifier did not report that the file verifies"
        outcome["signers"] = proof.get("signers") or []
        outcome["schemes"] = proof.get("schemes") or {}
        return outcome

    signers = proof.get("signers") or []
    if not signers:
        outcome["reason"] = "signing_not_verified"
        outcome["note"] = "the verifier reported no signer certificate"
        return outcome

    schemes = proof.get("schemes") or {}
    if not any(schemes.get(scheme) for scheme in SCHEMES):
        outcome["reason"] = "signing_not_verified"
        outcome["note"] = "the verifier reported no scheme that verified"
        outcome["signers"] = signers
        return outcome

    outcome.update(
        state="verified",
        reason=None,
        verified=True,
        certificate_sha256=signers[0]["certificate_sha256"],
        signers=signers,
        schemes=schemes,
        highest_verified_scheme=proof.get("highest_verified_scheme"),
        rotation_lineage=proof.get("rotation_lineage"),
        verifier=proof.get("verifier"),
        package=proof.get("package"),
        version_name=proof.get("version_name"),
        version_code=proof.get("version_code"),
    )
    return outcome


def identity_block(outcome: Dict[str, Any]) -> Dict[str, Any]:
    """The `signing` block identity extraction carries for a verified proof."""
    return {
        "scheme": outcome.get("highest_verified_scheme") or "v2_or_later",
        "certificate_sha256": outcome.get("certificate_sha256"),
        "verified": True,
        "signers": outcome.get("signers") or [],
        "schemes": outcome.get("schemes") or {},
        "rotation_lineage": outcome.get("rotation_lineage"),
        "verifier": outcome.get("verifier"),
        "proof_apk_sha256": outcome.get("proof_apk_sha256"),
        "reason": None,
    }

# -*- coding: utf-8 -*-
"""Artefact-to-run binding: nothing executes before this says it may.

The identity step reads what the artefact says it is (engine/identity.py). This
module compares that with what the program says it should be, and returns one of
three verdicts. The vocabulary is the same as the rest of the repository's, and
for the same reason: a boolean would have to answer yes in the case nobody
knows, and that case is the one that matters.

* `bound` - the package matches the reference and, where the reference names a
  signing certificate, the certificate matches it too.
* `refused` - the artefact contradicts the reference. A different package, or a
  different signing certificate, is a different application, and it never reaches
  an environment.
* `cannot_determine` - there is no reference to compare against, or the identity
  could not be read. The run may proceed only on an explicitly weaker basis,
  which the caller has to ask for and the bundle has to state: the pixels are
  bound to an uploaded artefact, not proven to be the program's application.

A file target has no package and no certificate, so its binding is the hash it
was received with. That is a weaker claim and it is named `hash_only` rather
than being folded into the same word as a package match.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

VERDICTS = ("bound", "refused", "cannot_determine")

BOUND = "bound"
REFUSED = "refused"
CANNOT_DETERMINE = "cannot_determine"

# Why a verdict came out the way it did. Codes are stable: a report, a test and
# a later reader all see the same word for the same situation.
REASONS = {
    "package_matched": "the package matches the reference",
    "certificate_matched": "the signing certificate matches the reference",
    "hash_only": "a file target has no package or certificate, so the hash is the binding",
    "package_mismatch": "the artefact's package is not the reference's package",
    "certificate_mismatch": "the artefact's signing certificate is not the reference's",
    "no_known_good_reference": "no reference exists to compare the artefact with",
    "identity_not_extracted": "identity extraction has not run for this artefact",
    "identity_cannot_determine": "identity extraction could not read the artefact",
    "certificate_not_extracted": "the reference names a certificate and the artefact's could not be read",
    "reference_incomplete": "the reference names neither a package nor a certificate",
    "multiple_signers": "the artefact carries more than one signer, so one matching signer is not the artefact's identity",
}


class BindingRefused(Exception):
    """A run that must not be provisioned, with the verdict that says why."""

    def __init__(self, code: str, message: str, verdict: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.verdict = verdict or {}


def _verdict(verdict: str, reason: str, *, allowed: bool, basis: str,
             record: Optional[Dict[str, Any]] = None,
             identity: Optional[Dict[str, Any]] = None,
             reference: Optional[Dict[str, Any]] = None,
             note: Optional[str] = None) -> Dict[str, Any]:
    signing = (identity or {}).get("signing") or {}
    out = {
        "verdict": verdict,
        "reason": reason,
        "reason_text": REASONS.get(reason, reason),
        "allowed": allowed,
        "basis": basis,
        "artefact": {
            "artefact_id": (record or {}).get("artefact_id"),
            "sha256": (record or {}).get("sha256"),
            "provenance": (record or {}).get("provenance"),
            "provenance_strength": (record or {}).get("provenance_strength"),
            "detected_type": (record or {}).get("detected_type"),
        },
        "reference": dict(reference or {}) or None,
        "identity": {
            "state": (identity or {}).get("state"),
            "package": (identity or {}).get("package"),
            # The verified fingerprint, and only that one, is named a fingerprint.
            "signing_certificate_sha256": signing.get("certificate_sha256"),
            "signing_certificate_verified": bool(signing.get("verified")),
            # A certificate read out of the archive by our own parse. It is an
            # observation a verifier could confirm or contradict, it is named as
            # extracted, and it never binds a run.
            "signing_certificate_extracted_sha256": signing.get("extracted_certificate_sha256"),
            "signing_scheme": signing.get("scheme"),
        },
    }
    if note:
        out["note"] = note
    return out


def bind(record: Dict[str, Any], identity: Optional[Dict[str, Any]],
         reference: Optional[Dict[str, Any]] = None, *, allow_unverified: bool = False) -> Dict[str, Any]:
    """Compare the artefact's identity with the program's reference.

    `allow_unverified` is the caller saying, in the request, that a run on a
    weaker basis is acceptable. Without it, anything short of a match is refused
    before provisioning; with it, the run may proceed and the verdict carries the
    basis the bundle has to state.
    """
    reference = dict(reference or {})
    wanted_package = (reference.get("package") or "").strip() or None
    wanted_cert = (reference.get("signing_certificate_sha256") or "").strip().lower() or None

    if not record:
        return _verdict(REFUSED, "identity_not_extracted", allowed=False, basis="none")
    if identity is None:
        return _verdict(
            CANNOT_DETERMINE, "identity_not_extracted",
            allowed=allow_unverified,
            basis="uploaded_artefact" if allow_unverified else "none",
            record=record,
            note=None if allow_unverified else "run refused: extract identity first, or ask for a weaker basis",
        )
    if identity.get("state") == "not_applicable":
        # A file target: the hash received is the binding, and the verdict says
        # which claim it is rather than reusing the word for a package match.
        return _verdict(BOUND, "hash_only", allowed=True, basis="hash_only", record=record, identity=identity)
    if identity.get("state") != "ok":
        return _verdict(
            CANNOT_DETERMINE, "identity_cannot_determine",
            allowed=allow_unverified,
            basis="uploaded_artefact" if allow_unverified else "none",
            record=record, identity=identity,
            note=None if allow_unverified else "run refused: the artefact's identity could not be read",
        )
    if not wanted_package and not wanted_cert:
        return _verdict(
            CANNOT_DETERMINE, "no_known_good_reference",
            allowed=allow_unverified,
            basis="uploaded_artefact" if allow_unverified else "none",
            record=record, identity=identity,
            note=None if allow_unverified else "run refused: name the reference the artefact has to match",
        )
    if wanted_package and identity.get("package") != wanted_package:
        return _verdict(REFUSED, "package_mismatch", allowed=False, basis="none",
                        record=record, identity=identity, reference=reference)
    signing = identity.get("signing") or {}
    if len(signing.get("signers") or []) > 1:
        # More than one signer means the file is attested by more than one
        # certificate. One of them matching the reference does not make the
        # artefact the reference's application, so the match is not used.
        return _verdict(REFUSED, "multiple_signers", allowed=False, basis="none",
                        record=record, identity=identity, reference=reference)
    if wanted_cert:
        # Only a verified fingerprint can satisfy the reference. An extracted
        # one is an observation about a file inside the archive, not proof that
        # this archive was signed with it.
        got_cert = (signing.get("certificate_sha256") or "").lower() or None
        if got_cert is None:
            return _verdict(
                CANNOT_DETERMINE, "certificate_not_extracted",
                allowed=allow_unverified,
                basis="uploaded_artefact" if allow_unverified else "none",
                record=record, identity=identity, reference=reference,
                note=None if allow_unverified else "run refused: the certificate could not be read from the artefact",
            )
        if got_cert != wanted_cert:
            return _verdict(REFUSED, "certificate_mismatch", allowed=False, basis="none",
                            record=record, identity=identity, reference=reference)
        return _verdict(BOUND, "certificate_matched", allowed=True, basis="certificate",
                        record=record, identity=identity, reference=reference)
    return _verdict(BOUND, "package_matched", allowed=True, basis="package",
                    record=record, identity=identity, reference=reference)


def require(verdict: Dict[str, Any]) -> Dict[str, Any]:
    """The gate a provisioning step calls. Raises unless the verdict allows a run."""
    if verdict.get("allowed") is True:
        return verdict
    raise BindingRefused(
        "artefact_not_bound",
        "The artefact is not bound to the program (%s): %s"
        % (verdict.get("reason"), verdict.get("reason_text") or ""),
        verdict,
    )


def bundle_sentence(verdict: Dict[str, Any]) -> Optional[str]:
    """What the evidence bundle says about the binding, or nothing when it is a match."""
    basis = verdict.get("basis")
    if basis == "uploaded_artefact":
        return ("the pixels are bound to an uploaded artefact (%s), not proven to be the "
                "program's application" % (verdict.get("artefact", {}).get("sha256") or "hash unknown"))
    if basis == "hash_only":
        return "the artefact is bound by its hash alone; a file target carries no package identity"
    return None

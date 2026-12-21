"""The signing identity comes from a verifier, and every refusal is proven.

The rule these tests hold: a fingerprint is only ever a fingerprint if a
documented verifier said, about this exact file, that the file verifies. A
certificate that can be read out of an archive is not evidence that the archive
was signed with it, so the tests below check the refusals first - a proof about
another build, a file modified after signing, a duplicated Signing Block, and
two signers where only one matches.
"""

import hashlib

import pytest

from engine import artefacts, binding, identity, signing
from tests.artefact_fixtures import apk_bytes

APKSIGNER_OUTPUT = """Verifies
Verified using v1 scheme (JAR signing): true
Verified using v2 scheme (APK Signature Scheme v2): true
Verified using v3 scheme (APK Signature Scheme v3): true
Verified using v3.1 scheme (APK Signature Scheme v3.1): false
Number of signers: 1
Signer #1 certificate DN: CN=Arsenal Test, O=Arsenal
Signer #1 certificate SHA-256 digest: %s
Signer #1 certificate SHA-1 digest: 0000000000000000000000000000000000000000
Signer #1 key algorithm: RSA
Signer #1 key size (bits): 2048
Signer #1 public key SHA-256 digest: 1111111111111111111111111111111111111111111111111111111111111111
"""

CERT_A = "a" * 64
CERT_B = "b" * 64


def _record(data):
    digest = hashlib.sha256(data).hexdigest()
    return {
        "artefact_id": "art_fixture",
        "sha256": digest,
        "size": len(data),
        "stored_key": digest,
        "detected_type": "apk_or_zip",
    }


def _proof(data, *, output=None, apk_sha256=None, schema=signing.PROOF_SCHEMA):
    parsed = signing.parse(output if output is not None else APKSIGNER_OUTPUT % CERT_A)
    return {
        "schema": schema,
        "apk_sha256": apk_sha256 if apk_sha256 is not None else hashlib.sha256(data).hexdigest(),
        "apk_size": len(data),
        "package": "com.example.app",
        "version_name": "1.2.3",
        "version_code": 42,
        "verifier": {"name": "apksigner", "version": "0.9"},
        "output": output if output is not None else APKSIGNER_OUTPUT % CERT_A,
        **parsed,
    }


def _stored(tmp_path, data):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    digest = hashlib.sha256(data).hexdigest()
    store.put(artefacts.QUARANTINE, digest, data)
    return store, {
        "artefact_id": "art_fixture",
        "sha256": digest,
        "size": len(data),
        "stored_key": digest,
        "detected_type": "apk_or_zip",
    }


def test_a_verifying_proof_establishes_the_fingerprint_and_the_schemes():
    data = apk_bytes()
    proof = _proof(data)

    outcome = signing.verify_proof(proof, _record(data))

    assert outcome["state"] == "verified"
    assert outcome["certificate_sha256"] == CERT_A
    assert outcome["highest_verified_scheme"] == "v3"
    assert outcome["schemes"] == {"v1": True, "v2": True, "v3": True, "v3.1": False}
    assert outcome["verifier"] == {"name": "apksigner", "version": "0.9"}


def test_a_proof_about_a_different_build_is_refused():
    """The one field that stops a proof about another APK being attached to this one."""
    data = apk_bytes()
    proof = _proof(data, apk_sha256="c" * 64)

    outcome = signing.verify_proof(proof, _record(data))

    assert outcome["state"] == "cannot_determine"
    assert outcome["reason"] == "proof_apk_hash_mismatch"
    assert outcome["verified"] is False
    assert outcome["certificate_sha256"] is None


def test_a_file_modified_after_signing_is_refused_even_though_the_certificate_is_readable():
    """apksigner prints the certificate and still says the file does not verify."""
    output = APKSIGNER_OUTPUT % CERT_A
    output = output.replace("Verifies\n", "DOES NOT VERIFY\n")
    output = output.replace("Verified using v2 scheme (APK Signature Scheme v2): true",
                            "Verified using v2 scheme (APK Signature Scheme v2): false")
    output += "ERROR: APK Signature Scheme v2 signature over APK contents did not verify\n"
    data = apk_bytes()
    proof = _proof(data, output=output)

    outcome = signing.verify_proof(proof, _record(data))

    assert outcome["state"] == "cannot_determine"
    assert outcome["reason"] == "signing_not_verified"
    assert outcome["verified"] is False
    assert outcome["certificate_sha256"] is None
    # The digest the verifier printed is kept for a reader, and it is not a
    # fingerprint: nothing downstream may bind on it.
    assert outcome["signers"][0]["certificate_sha256"] == CERT_A


def test_a_duplicated_signing_block_is_refused():
    """The documented case where two tools disagree about which key signed what."""
    output = "DOES NOT VERIFY\n"
    output += "ERROR: APK Signing Block was found more than once in the APK\n"
    output += "Signer #1 certificate SHA-256 digest: %s\n" % CERT_A
    data = apk_bytes(signing_block=True)
    proof = _proof(data, output=output)

    outcome = signing.verify_proof(proof, _record(data))

    assert outcome["state"] == "cannot_determine"
    assert outcome["reason"] == "signing_not_verified"
    assert outcome["certificate_sha256"] is None


def test_a_v3_rotation_is_recognised_through_its_lineage():
    output = APKSIGNER_OUTPUT % CERT_A
    output += "Signer #1 certificate lineage: %s -> %s\n" % (CERT_B, CERT_A)
    data = apk_bytes(signing_block=True)
    proof = _proof(data, output=output)

    outcome = signing.verify_proof(proof, _record(data))

    assert outcome["state"] == "verified"
    assert outcome["highest_verified_scheme"] == "v3"
    assert outcome["certificate_sha256"] == CERT_A
    assert outcome["rotation_lineage"]["digests"] == [CERT_B, CERT_A]


def test_two_signers_do_not_pass_because_one_of_them_matches():
    output = APKSIGNER_OUTPUT % CERT_A
    output += "Number of signers: 2\n"
    output += "Signer #2 certificate DN: CN=Someone Else\n"
    output += "Signer #2 certificate SHA-256 digest: %s\n" % CERT_B
    data = apk_bytes(signing_block=True)
    proof = _proof(data, output=output)
    record = _record(data)

    outcome = signing.verify_proof(proof, record)
    assert outcome["state"] == "verified"
    assert [signer["certificate_sha256"] for signer in outcome["signers"]] == [CERT_A, CERT_B]

    extracted = identity.extract(record, provider=_stored(  # noqa: F841 - the store is the point
        _tmpdir(), data)[0], proof=proof)
    verdict = binding.bind(record, extracted, {"package": "com.example.app",
                                              "signing_certificate_sha256": CERT_A})

    assert verdict["verdict"] == "refused"
    assert verdict["reason"] == "multiple_signers"


def test_a_proof_with_an_unknown_schema_is_refused():
    data = apk_bytes()
    proof = _proof(data, schema="arsenal-signing-proof/99")

    outcome = signing.verify_proof(proof, _record(data))

    assert outcome["reason"] == "proof_schema_unsupported"
    assert outcome["verified"] is False


def test_an_absent_verifier_is_named_rather_than_worked_around():
    with pytest.raises(signing.SigningError) as refused:
        signing.build("/nonexistent.apk", apk_sha256="d" * 64, apksigner="apksigner-not-installed")

    assert refused.value.code == "verifier_unavailable"
    assert refused.value.http_status == 503


def test_identity_without_a_proof_says_signing_is_not_verified(tmp_path):
    data = apk_bytes(signing_block=True)
    store, record = _stored(tmp_path, data)

    extracted = identity.extract(record, provider=store)

    assert extracted["signing"]["scheme"] == "v2_or_later"
    assert extracted["signing"]["certificate_sha256"] is None
    assert extracted["signing"]["verified"] is False
    assert extracted["signing"]["reason"] == "signing_not_verified"


def test_identity_with_a_verified_proof_carries_the_verified_fingerprint(tmp_path):
    data = apk_bytes(signing_block=True)
    store, record = _stored(tmp_path, data)

    extracted = identity.extract(record, provider=store, proof=_proof(data))

    assert extracted["signing"]["verified"] is True
    assert extracted["signing"]["certificate_sha256"] == CERT_A
    verdict = binding.bind(record, extracted, {"package": "com.example.app",
                                               "signing_certificate_sha256": CERT_A})
    assert verdict["verdict"] == "bound"
    assert verdict["reason"] == "certificate_matched"


def test_identity_with_a_proof_for_another_build_is_not_bound(tmp_path):
    data = apk_bytes(signing_block=True)
    store, record = _stored(tmp_path, data)

    extracted = identity.extract(record, provider=store,
                                 proof=_proof(data, apk_sha256="c" * 64))

    assert extracted["signing"]["verified"] is False
    assert extracted["signing"]["reason"] == "proof_apk_hash_mismatch"
    verdict = binding.bind(record, extracted, {"package": "com.example.app",
                                               "signing_certificate_sha256": CERT_A})
    assert verdict["verdict"] == "cannot_determine"
    assert verdict["reason"] == "certificate_not_extracted"


def _tmpdir():
    import tempfile
    return tempfile.mkdtemp()

def test_the_verdict_names_the_verified_fingerprint_and_the_extracted_one_separately(tmp_path):
    """A reader must be able to tell which certificate bound the run."""
    data = apk_bytes(signing_block=True)
    store, record = _stored(tmp_path, data)

    extracted = identity.extract(record, provider=store, proof=_proof(data))
    verdict = binding.bind(record, extracted, {"package": "com.example.app",
                                               "signing_certificate_sha256": CERT_A})

    assert verdict["identity"]["signing_certificate_sha256"] == CERT_A
    assert verdict["identity"]["signing_certificate_verified"] is True
    assert verdict["identity"]["signing_certificate_extracted_sha256"] is None

    unverified = identity.extract(record, provider=store)
    verdict = binding.bind(record, unverified, {"package": "com.example.app",
                                                "signing_certificate_sha256": CERT_A})
    assert verdict["verdict"] == "cannot_determine"
    assert verdict["identity"]["signing_certificate_sha256"] is None
    assert verdict["identity"]["signing_certificate_verified"] is False
    # A v2 or v3 artefact carries no certificate we can even observe: there is
    # nothing to read out of the archive, so both fields are empty and the
    # verdict says cannot_determine rather than inventing a basis.
    assert verdict["identity"]["signing_certificate_extracted_sha256"] is None

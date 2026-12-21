"""Identity extraction: what it reads, and every way it says it cannot.

The rule these tests hold: a parse failure is an outcome with a reason, never an
exception and never a rejected upload. The artefact is in quarantine either way.
"""

import hashlib

import pytest

from engine import artefacts, identity
from tests.artefact_fixtures import apk_bytes, manifest_axml


def _stored(tmp_path, data, detected_type="apk_or_zip"):
    store = artefacts.LocalStorageProvider(str(tmp_path))
    digest = hashlib.sha256(data).hexdigest()
    store.put(artefacts.QUARANTINE, digest, data)
    return store, {
        "artefact_id": "art_fixture",
        "sha256": digest,
        "size": len(data),
        "stored_key": digest,
        "detected_type": detected_type,
    }


def test_a_well_formed_apk_yields_package_and_version(tmp_path):
    data = apk_bytes(package="com.example.app", version_name="1.2.3", version_code=42)
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store)

    assert result["state"] == "ok"
    assert result["package"] == "com.example.app"
    assert result["version_name"] == "1.2.3"
    assert result["version_code"] == 42
    assert result["artefact_sha256"] == record["sha256"]


def test_a_missing_manifest_is_cannot_determine(tmp_path):
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("classes.dex", b"dex\n035\0")
    data = buffer.getvalue()
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store)

    assert result["state"] == "cannot_determine"
    assert result["reason"] == "no_manifest_in_archive"


def test_a_manifest_that_is_not_compiled_xml_is_cannot_determine(tmp_path):
    data = apk_bytes(manifest=b"<manifest package='com.example.app'/>")
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store)

    assert result["state"] == "cannot_determine"
    assert result["reason"].startswith("manifest_not_parsed")


def test_a_file_that_is_not_a_zip_is_cannot_determine(tmp_path):
    data = b"PK\x03\x04" + b"not a zip at all" * 10
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store)

    assert result["state"] == "cannot_determine"
    assert result["reason"] == "not_a_zip_archive"


def test_a_stored_copy_that_is_not_the_received_artefact_is_named_as_that(tmp_path):
    data = apk_bytes()
    store, record = _stored(tmp_path, data)
    store.put(artefacts.QUARANTINE, record["sha256"], data + b"appended")

    result = identity.extract(record, provider=store)

    assert result["state"] == "cannot_determine"
    assert result["reason"] == "stored_copy_hash_mismatch"


def test_an_artefact_over_the_identity_budget_is_not_read(tmp_path):
    data = apk_bytes()
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store, max_bytes=len(data) - 1)

    assert result["state"] == "cannot_determine"
    assert result["reason"] == "artefact_over_identity_budget"


def test_a_file_type_with_no_identity_fields_is_not_applicable(tmp_path):
    data = b"%PDF-1.4 fake body"
    store, record = _stored(tmp_path, data, detected_type="pdf")

    result = identity.extract(record, provider=store)

    assert result["state"] == "not_applicable"
    assert result["reason"] == "no_identity_fields_for_this_type"


def test_a_v2_signing_block_is_named_and_its_certificate_is_not_claimed(tmp_path):
    data = apk_bytes(signing_block=True)
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store)

    assert result["state"] == "ok"
    assert result["signing"]["scheme"] == "v2_or_later"
    assert result["signing"]["certificate_sha256"] is None
    assert result["signing"]["verified"] is False
    assert result["signing"]["reason"] == "signing_not_verified"


def test_an_unsigned_apk_says_so_rather_than_guessing(tmp_path):
    data = apk_bytes()
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store)

    assert result["signing"]["scheme"] == "none"
    assert result["signing"]["certificate_sha256"] is None
    assert result["signing"]["reason"] == "no_signature_found"


def test_a_v1_signature_yields_an_observed_certificate_that_is_not_a_fingerprint(tmp_path):
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID
    import datetime

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Arsenal Test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    signature = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"fixture")
        .add_signer(certificate, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    expected = hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()
    data = apk_bytes(extra_files={"META-INF/CERT.RSA": signature})
    store, record = _stored(tmp_path, data)

    result = identity.extract(record, provider=store)

    assert result["signing"]["scheme"] == "v1"
    # The certificate is readable and it is not evidence: a signature file can
    # be copied into another archive. The digest is kept as an observation, and
    # the fingerprint binding may use comes from the analysis plane's verifier.
    assert result["signing"]["certificate_sha256"] is None
    assert result["signing"]["verified"] is False
    assert result["signing"]["extracted_certificate_sha256"] == expected

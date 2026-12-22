# -*- coding: utf-8 -*-
"""An APK this repository signs itself, so a provenance check has a known answer.

`apk_provenance` claims things about a file - whose key signed it, whether the
signature covers these bytes, whether the signer is the vendor the run expects.
A sample downloaded from a mirror cannot check that claim, because nobody knows
what the right answer was for that file. Here the answer is the builder's own
input: two key pairs are written into this module, the certificate is built from
one of them field by field, the JAR manifest digests are computed from the
entries the builder wrote, and the v2 block is assembled and signed over a file
whose sections the builder laid out itself.

What is deliberately not here: the openssl certificate files the first draft
used. A certificate built by this module can be rebuilt byte for byte from the
constants below, so the fingerprint a test asserts is derived rather than pasted,
and the same Name encoding is reused inside the PKCS#7 block instead of being
read back out of a certificate.

Every helper is a writer. Nothing in this module parses a signature; that is the
tool's job, and a fixture that shares the tool's parser would prove nothing.
"""

from __future__ import annotations

import base64
import hashlib
import os
import struct
import tempfile
import zlib

import re_fixtures

# Two RSA-2048 keys, generated once and written here. The vendor key signs the
# build a program's own listing would ship; the mirror key signs the repack.
VENDOR = {
    "n": int(
        "8c751369aaced3dc9f37674ebeefc10ad27bbba89753dae0ae14ee3e60510a46"
        "784e6294218e41b9ab36b7cb542c1c3e80c3305c32965ecbf89aa6eca21c1c23"
        "eec2c88d04aa8a2c2324677025bb363447bfbc3353b9ccbc2d04117676e8351d"
        "90b400298c334bae0afb281e68f13d13150d27325d124baf603e2aaa839696da"
        "a1f57b4c5b6e3ce38481fb56e5ec8f59d04a0dbf2d1c8cdf3b49f465ac1888"
        "d69a919d47465bf00db172d05d0cbdc3e903fb49921ee35f155a89a6b9fffe"
        "679c6bd6a634651376276de2d0c7ad9f8116c0b00b6a04ea4fa2212a0fbc45"
        "bdba4b3a52c0bc74f3d2f3b98ae50f8abee993ab1abd6c19fe221d9ce0460e"
        "b33a1d67", 16),
    "d": int(
        "e9b6fb7bc88cd5068ca85419395318ea391df53f586460164794ec6f3e8af033"
        "7287268bf634bade32d749dd3bf7bf7256da738df6b48a9392334459b1d05f18"
        "2b7852337f4adc6a5fcf78e4538f1612c83b72f35ff8bad97979062b13e62fa"
        "6928747533071ea6c203995f82eb1bbe96a0e08e59f98e1f76088bbd61f950e"
        "f7d180b98eef32cf245be04757da9611ee3c34c11106429ac52562354375524"
        "8259ad0bcd7e0bac02d71e71dfafc1d8acce9cab9bec4d7917e21e3c842729"
        "96e57129eb87c43b59b0c7949e7d6470b1f580c69c0b35d541e186ed30900e"
        "71d31ccee89a46d6cb1aca65b22e4703e78fb7ad903577a8fa4431d16b66b4"
        "9adc2961", 16),
    "e": 65537,
    "cn": "Fixture Vendor Ltd",
    "o": "Fixture Vendor Ltd",
    "serial": 0x0A0B0C0D0E0F,
}
MIRROR = {
    "n": int(
        "b45dab9008e0e95d300db0695600f3cbfb5b7e1b6eab6df53285ff5f9c9cf630"
        "d81f77226b5ec7a91b950a0fbf9eaf1f1a216160f8024e2510c1fa8c09c01e"
        "8a11183b12c2b694895eab505c00c8a3b7bf9934bffb8169bc9a98396db041"
        "3112782ea5ca21eff31125628b400613d2d013e73b1a6d4ca137ebd7881252"
        "62698b951334f946558de4e09039b9f5b46fa30dc269e44fc9707c9b6b9a31"
        "64c271f4890031e1b0fe3c591e73569624caabeebd7a6a219981b4ed70ffa5"
        "58a986e7e51a735b03b1aafd7b8bfb22d9af3606affe1a5ce369ed02755ac1"
        "658130d56aa10ce85664ff0abfcad1f710402ba3264799b004405984dcd14a6"
        "6de7c819d84ab", 16),
    "d": int(
        "59dede906b4c1e1b77c92a60a220e1597f4a4c60c0d91c75f391bef8562203ad"
        "bcd298db06a2f85b73c9e4748a67381d08391fbb60784d95bc6edb3791d82f"
        "9f5dfb33dc1a373d75e13cfd528a756ed62cdadae4da1dd6a0ca6b151a699b"
        "622730c91584cd3a316416bbae64dd625d459ed535a6ea552773a4c9051d13"
        "fdc3569797d5d8c150c8e378ef9266cc4248fb6dc6150284374087b5caa14e"
        "599d41236d4d03350c170dd44e3bcedea9b6e9023bbbfe95abe26df29f2a67"
        "da1fa4284c56d61b0969caac4dd08cf8a3f23fc15d1c8c53519264da56c379"
        "d367b3d0cd431103f12b6aba93b77a4e58b151cf9ace2e397050d1497d6bd1"
        "080ca21167b349", 16),
    "e": 65537,
    "cn": "Repack Mirror",
    "o": "Repack Mirror",
    "serial": 0x0A0B0C0D0E10,
}
KEYS = {"vendor": VENDOR, "mirror": MIRROR}

V2_ID = 0x7109871A
V3_ID = 0xF05368C0
SIG_ALGO_RSA_SHA256 = 0x0103
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_RSA = "1.2.840.113549.1.1.1"
OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"

DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


# ---------------------------------------------------------------------------
# DER, written
# ---------------------------------------------------------------------------
def _length(size):
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, body):
    return bytes([tag]) + _length(len(body)) + body


def seq(*items):
    return _tlv(0x30, b"".join(items))


def set_(*items):
    return _tlv(0x31, b"".join(items))


def integer(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)


def oid(dotted):
    parts = [int(part) for part in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = bytearray([part & 0x7F])
        part >>= 7
        while part:
            chunk.insert(0, 0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(chunk)
    return _tlv(0x06, body)


def null():
    return b"\x05\x00"


def octet_string(body):
    return _tlv(0x04, body)


def utf8(text):
    return _tlv(0x0C, text.encode("utf-8"))


def utctime(text):
    return _tlv(0x17, text.encode("ascii"))


def bit_string(body):
    return _tlv(0x03, b"\x00" + body)


def context(number, body):
    return _tlv(0xA0 | number, body)


# ---------------------------------------------------------------------------
# RSA, as a signer
# ---------------------------------------------------------------------------
def rsa_sign(key, message, hash_name="sha256"):
    """PKCS#1 v1.5 signature over `message`, encoded the way a verifier expects."""
    digest = hashlib.new(hash_name, message).digest()
    size = (key["n"].bit_length() + 7) // 8
    wanted = DIGEST_INFO_SHA256 + digest
    block = b"\x00\x01" + b"\xff" * (size - len(wanted) - 3) + b"\x00" + wanted
    signature = pow(int.from_bytes(block, "big"), key["d"], key["n"])
    return signature.to_bytes(size, "big")


def name(key):
    return seq(
        set_(seq(oid("2.5.4.6"), utf8("US"))),
        set_(seq(oid("2.5.4.10"), utf8(key["o"]))),
        set_(seq(oid("2.5.4.3"), utf8(key["cn"]))),
    )


def certificate(key):
    """A self-signed certificate for one of the two keys, built here."""
    issuer = name(key)
    algorithm = seq(oid(OID_SHA256_WITH_RSA), null())
    spki = seq(
        seq(oid(OID_RSA), null()),
        bit_string(seq(integer(key["n"]), integer(key["e"]))),
    )
    tbs = seq(
        context(0, integer(2)),
        integer(key["serial"]),
        algorithm,
        issuer,
        seq(utctime("200101000000Z"), utctime("491231000000Z")),
        issuer,
        spki,
    )
    return seq(tbs, algorithm, bit_string(rsa_sign(key, tbs)))


def fingerprint(der, algorithm="sha256"):
    return hashlib.new(algorithm, der).hexdigest()


# ---------------------------------------------------------------------------
# The zip, assembled with its own offsets
# ---------------------------------------------------------------------------
def assemble(entries):
    """A stored-entry zip built here: (bytes, central-directory offset, size)."""
    out = bytearray()
    central = bytearray()
    offsets = {}
    for entry_name, data in entries:
        offsets[entry_name] = len(out)
        raw_name = entry_name.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0,
                           crc, len(data), len(data), len(raw_name), 0)
        out += raw_name + data
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0,
                               crc, len(data), len(data), len(raw_name), 0, 0, 0, 0, 0,
                               offsets[entry_name])
        central += raw_name
    cd_offset = len(out)
    out += central
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries),
                       len(central), cd_offset, 0)
    return bytes(out), cd_offset, len(central)


def _lp(body):
    return struct.pack("<I", len(body)) + body


def content_digest(sections, algorithm="sha256"):
    """The v2/v3 chunked digest, written here from the format's own definition."""
    chunk_size = 1 << 20
    chunks = []
    for section in sections:
        for start in range(0, len(section), chunk_size):
            piece = section[start:start + chunk_size]
            chunks.append(hashlib.new(algorithm,
                                      b"\xa5" + struct.pack("<I", len(piece)) + piece).digest())
    return hashlib.new(algorithm,
                       b"\x5a" + struct.pack("<I", len(chunks)) + b"".join(chunks)).digest()


def _signer_block(blob, cd_offset, cd_size, key, scheme="v2"):
    sections = [blob[0:cd_offset], blob[cd_offset:cd_offset + cd_size],
                blob[cd_offset + cd_size:]]
    digest = content_digest(sections)
    der = certificate(key)
    signed_data = (
        _lp(_lp(struct.pack("<I", SIG_ALGO_RSA_SHA256) + _lp(digest)))
        + _lp(_lp(der))
        + _lp(b"")
    )
    signature = rsa_sign(key, signed_data)
    spki = seq(seq(oid(OID_RSA), null()),
               bit_string(seq(integer(key["n"]), integer(key["e"]))))
    signer = _lp(signed_data) + _lp(_lp(struct.pack("<I", SIG_ALGO_RSA_SHA256) + _lp(signature))) + _lp(spki)
    # The block's value is a length-prefixed sequence of length-prefixed signers,
    # so the signer is wrapped twice: once as a sequence item, once as the sequence.
    return _lp(_lp(signer)), der


def _signing_block(pairs):
    body = b"".join(struct.pack("<Q", len(value) + 4) + struct.pack("<I", pair_id) + value
                    for pair_id, value in pairs)
    size = len(body) + 8 + 16
    return struct.pack("<Q", size) + body + struct.pack("<Q", size) + b"APK Sig Block 42"


def build_signed_apk(sign_v1=True, sign_v2=True, v1_key="vendor", v2_key="vendor",
                     extra_entry=None, uncovered_entry=None, tamper=False, directory=None):
    """A signed APK and the truth about it: who signed it, and with what.

    `extra_entry` is added before signing, so it is covered. `uncovered_entry` is
    added after signing, which is the shape a mirror's injection takes: the
    signature is intact, and there is a file in the container nothing signed.
    """
    base, truth = re_fixtures.build_apk()
    import io
    import zipfile
    with zipfile.ZipFile(io.BytesIO(base)) as archive:
        entries = [(info.filename, archive.read(info.filename))
                   for info in archive.infolist() if not info.filename.startswith("META-INF/")]
    if extra_entry:
        entries.append(extra_entry)
    covered = list(entries)

    certificates = {}
    if sign_v1:
        key = KEYS[v1_key]
        der = certificate(key)
        certificates["v1"] = der
        lines = ["Manifest-Version: 1.0", "Created-By: curated-arsenal provenance fixture", ""]
        for entry_name, data in covered:
            digest = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            lines += ["Name: %s" % entry_name, "SHA-256-Digest: %s" % digest, ""]
        manifest = ("\r\n".join(lines) + "\r\n").encode("utf-8")
        sf_lines = ["Signature-Version: 1.0",
                    "Created-By: curated-arsenal provenance fixture",
                    "SHA-256-Digest-Manifest: %s"
                    % base64.b64encode(hashlib.sha256(manifest).digest()).decode("ascii")]
        if sign_v2:
            # The rollback-protection attribute a v2-signed APK carries.
            sf_lines.append("X-Android-APK-Signed: 2")
        sf = ("\r\n".join(sf_lines) + "\r\n\r\n").encode("utf-8")
        signed_data = seq(
            integer(1),
            set_(seq(oid(OID_SHA256), null())),
            seq(oid(OID_DATA)),
            context(0, der),
            set_(seq(integer(1), seq(name(key), integer(key["serial"])),
                     seq(oid(OID_SHA256), null()),
                     seq(oid(OID_RSA), null()),
                     octet_string(rsa_sign(key, sf)))),
        )
        pkcs7 = seq(oid(OID_SIGNED_DATA), context(0, signed_data))
        entries = entries + [("META-INF/MANIFEST.MF", manifest),
                             ("META-INF/CERT.SF", sf),
                             ("META-INF/CERT.RSA", pkcs7)]

    blob, cd_offset, cd_size = assemble(entries)
    if sign_v2:
        pair_value, der = _signer_block(blob, cd_offset, cd_size, KEYS[v2_key])
        certificates["v2"] = der
        block = _signing_block([(V2_ID, pair_value)])
        eocd = blob[cd_offset + cd_size:]
        patched = bytearray(eocd)
        struct.pack_into("<I", patched, 16, cd_offset + len(block))
        blob = blob[0:cd_offset] + block + blob[cd_offset:cd_offset + cd_size] + bytes(patched)

    if uncovered_entry:
        entries = entries + [uncovered_entry]
        blob, cd_offset, cd_size = assemble(entries)

    if tamper:
        # One byte inside the first entry's data, after every signature was made.
        target = entries[0][0]
        start = blob.index(entries[0][1])
        blob = blob[:start + 4] + bytes([blob[start + 4] ^ 0xFF]) + blob[start + 5:]

    directory = directory or tempfile.mkdtemp(prefix="apk-provenance-")
    path = os.path.join(directory, "fixture-signed.apk")
    with open(path, "wb") as handle:
        handle.write(blob)

    facts = {
        "path": path,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size": len(blob),
        "package": truth["package"],
        "schemes": {"v1": bool(sign_v1), "v2": bool(sign_v2)},
        "signers": {scheme: {"cn": KEYS[v1_key if scheme == "v1" else v2_key]["cn"],
                             "sha256": fingerprint(der)}
                    for scheme, der in certificates.items()},
        "entries": [name for name, _ in entries],
        "tampered": bool(tamper),
        "truth": truth,
    }
    return path, facts

"""Builders for artefact fixtures: a small APK, and the shapes that must fail.

The identity step reads a ZIP whose AndroidManifest.xml is compiled Android XML.
Nothing in the repository carried such a fixture, so it is built here byte by
byte: a string pool, one `manifest` element with three attributes, and an end
node. The point of building it rather than committing a binary is that the test
can then vary one field at a time.
"""

import io
import struct
import zipfile

NO_INDEX = 0xFFFFFFFF
CHUNK_XML, CHUNK_STRINGS, NODE_START, NODE_END = 0x0003, 0x0001, 0x0102, 0x0103
TYPE_STRING, TYPE_INT_DEC = 0x03, 0x10

# The DOS epoch, and the only timestamp any entry in a fixture may carry.
FIXED_ENTRY_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def _entry(name):
    """A ZIP entry stamped with a constant, so the same call is the same bytes.

    `zipfile.writestr` dates a string arcname with `time.localtime(time.time())[:6]`:
    the wall clock, in the timezone the process runs in. Two calls a second apart
    therefore built two different files, and two different digests.

    That is what failed `test_an_upload_returns_a_record_and_does_not_extract_identity`
    in the python 3.12 job on 2026-12-24. The test built the fixture, uploaded it,
    then built it again to compute the digest it expected, and the second build landed
    on the next DOS time tick: the record carried `8cd3e649...86678e` (18:05:20Z) and
    the rebuild was `b96b0d8c...1cfb4d5` (18:05:22Z). Two bytes differed, both of them
    the entry's time field, and the assertion compared two files instead of one.

    A fixture in this repository is an identity, so it carries a fixed timestamp and
    the bytes do not depend on when, or where, the test ran.
    """
    info = zipfile.ZipInfo(name, date_time=FIXED_ENTRY_TIMESTAMP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o600 << 16
    return info


def _string_pool(strings):
    offsets = []
    data = b""
    for value in strings:
        offsets.append(len(data))
        encoded = value.encode("utf-8")
        data += bytes([len(value), len(encoded)]) + encoded + b"\0"
    while len(data) % 4:
        data += b"\0"
    header = 28
    strings_start = header + 4 * len(strings)
    body = b"".join(struct.pack("<I", offset) for offset in offsets) + data
    size = header + len(body)
    chunk = struct.pack("<HHI", CHUNK_STRINGS, header, size)
    chunk += struct.pack("<5I", len(strings), 0, 0x100, strings_start, 0)
    return chunk + body


def _start_element(name_index, attributes):
    body = struct.pack("<II", 0, NO_INDEX)          # lineNumber, comment
    body += struct.pack("<II", NO_INDEX, name_index)  # namespace, name
    body += struct.pack("<HHHHHH", 20, 20, len(attributes), 0, 0, 0)
    for attribute in attributes:
        body += struct.pack("<III", NO_INDEX, attribute["name"], NO_INDEX)
        if attribute["type"] == TYPE_STRING:
            body += struct.pack("<HBBI", 8, 0, TYPE_STRING, attribute["value"])
        else:
            body += struct.pack("<HBBI", 8, 0, TYPE_INT_DEC, attribute["value"])
    header = 16
    return struct.pack("<HHI", NODE_START, header, header + len(body)) + body


def _end_element(name_index):
    header = 16
    body = struct.pack("<II", 0, NO_INDEX) + struct.pack("<II", NO_INDEX, name_index)
    return struct.pack("<HHI", NODE_END, header, header + len(body)) + body


def manifest_axml(package="com.example.app", version_name="1.2.3", version_code=42):
    strings = ["manifest", "package", "versionName", "versionCode", package, version_name]
    pool = _string_pool(strings)
    element = _start_element(
        0,
        [
            {"name": 1, "type": TYPE_STRING, "value": 4},
            {"name": 2, "type": TYPE_STRING, "value": 5},
            {"name": 3, "type": TYPE_INT_DEC, "value": version_code},
        ],
    )
    end = _end_element(0)
    body = pool + element + end
    return struct.pack("<HHI", CHUNK_XML, 8, 8 + len(body)) + body


def apk_bytes(package="com.example.app", version_name="1.2.3", version_code=42,
              manifest=None, extra_files=None, signing_block=False):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_entry("AndroidManifest.xml"), manifest if manifest is not None else manifest_axml(
            package=package, version_name=version_name, version_code=version_code
        ))
        for name, payload in (extra_files or {}).items():
            archive.writestr(_entry(name), payload)
    data = buffer.getvalue()
    if signing_block:
        # The real block sits before the central directory; identity only looks
        # for the magic, so appending it is enough to exercise that branch.
        data = data + b"APK Sig Block 42"
    return data

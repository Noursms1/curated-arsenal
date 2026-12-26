"""The artefact fixture is an identity, so its bytes are pinned here.

`tests/artefact_fixtures.py` builds the APK that the upload tests send. A fixture
whose bytes move is not a fixture: on 2026-12-24 the ZIP entry carried
`time.localtime()`, so two builds a second apart were two files, and
`test_an_upload_returns_a_record_and_does_not_extract_identity` compared a record
against one it was not made from.

`tests/test_artefact_routes.py` holds the clock: two builds with the clock forced
two seconds apart have to be one file. That test cannot see an input that is
constant inside one process and differs between processes - a PID, an import-time
seed, a temp directory, the environment, the locale - because both of its builds
share it. A leak from any of those would pass it and still differ between two CI
runs, which is the same defect one level down.

The digest is what closes that. Any input from any source that reaches the bytes
changes them, and the literal below fails.

The literals pin the compression as well as the content, because they are the
whole file. Both interpreters in the CI matrix produce them; if a future Python
release deflates differently, that is a real change to what the fixture is, and
the failure is to be read rather than patched away.
"""

import hashlib
import io
import zipfile

from tests.artefact_fixtures import FIXED_ENTRY_TIMESTAMP, apk_bytes

PACKAGE = "com.example.app"

# sha256 of apk_bytes(package="com.example.app"), 284 bytes.
GOLDEN_DIGEST = "c3c1041f68b22fb7e056967812c03c9d12e31f5215711b1e9bfb32ca5864b1cc"
GOLDEN_SIZE = 284

# The same build with two more entries, 504 bytes. This one also pins the order
# the entries are written in and the timestamp of an entry added after the
# manifest, so reverting only the second `writestr` call fails here.
EXTRA_FILES = {"res/raw/a.txt": b"arsenal\n", "classes.dex": b"dex\n035\x00"}
GOLDEN_DIGEST_MULTI_ENTRY = "56f2e70fcb4511587c839fae83d11cae3c0932fe9a2c22abd6f54b2920f25852"
GOLDEN_SIZE_MULTI_ENTRY = 504


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def test_the_apk_fixture_has_this_exact_digest():
    data = apk_bytes(package=PACKAGE)

    assert _digest(data) == GOLDEN_DIGEST, (
        "the fixture's bytes moved: %s over %d bytes, and the pinned digest is %s over %d"
        % (_digest(data), len(data), GOLDEN_DIGEST, GOLDEN_SIZE))
    assert len(data) == GOLDEN_SIZE


def test_the_multi_entry_apk_fixture_has_this_exact_digest():
    data = apk_bytes(package=PACKAGE, extra_files=EXTRA_FILES)

    assert _digest(data) == GOLDEN_DIGEST_MULTI_ENTRY, (
        "the fixture's bytes moved: %s over %d bytes, and the pinned digest is %s over %d"
        % (_digest(data), len(data), GOLDEN_DIGEST_MULTI_ENTRY, GOLDEN_SIZE_MULTI_ENTRY))
    assert len(data) == GOLDEN_SIZE_MULTI_ENTRY


def test_every_entry_carries_the_dos_epoch():
    """The mechanism, readable: no entry reads a clock, and the order is fixed."""
    data = apk_bytes(package=PACKAGE, extra_files=EXTRA_FILES)
    entries = zipfile.ZipFile(io.BytesIO(data)).infolist()

    assert [entry.filename for entry in entries] == [
        "AndroidManifest.xml", "res/raw/a.txt", "classes.dex"]
    assert {entry.date_time for entry in entries} == {FIXED_ENTRY_TIMESTAMP}

# CATEGORY: Build
"""Review the main app settings in a local iOS IPA you maintain.

Reads the one top-level app's Info.plist from an IPA and reports the bundle ID,
the declared App Transport Security flags, the exception-domain count, the
number of unique URL schemes, the file-sharing flags and the main app's
framework names. Domain and scheme strings are counted, never printed.

Nothing is extracted to disk, no code in the input is run, and no network,
Xcode or device is needed. Nested extensions, signatures and entitlements are
not inspected.
"""
import argparse
import json
import plistlib
import sys
import zipfile
from pathlib import Path, PurePosixPath

ENTRY_LIMIT = 50_000
ARCHIVE_LIMIT = 512 * 1024 * 1024
METADATA_LIMIT = 2 * 1024 * 1024


def check_archive_size(path):
    if not path.is_file() or path.stat().st_size > ARCHIVE_LIMIT:
        raise ValueError('expected a regular ZIP archive of at most 512 MiB')


def zip_entries(archive):
    entries = archive.infolist()
    if len(entries) > ENTRY_LIMIT:
        raise ValueError('archive contains too many entries')
    return entries


def zip_member(archive, entries, name):
    matches = [entry for entry in entries if entry.filename == name]
    if len(matches) != 1:
        raise ValueError('archive metadata member is missing or ambiguous')
    entry = matches[0]
    if entry.file_size > METADATA_LIMIT:
        raise ValueError('archive metadata member exceeds size limit')
    with archive.open(entry) as handle:
        data = handle.read(METADATA_LIMIT + 1)
    if len(data) > METADATA_LIMIT:
        raise ValueError('archive metadata member exceeds size limit')
    return data


def audit_ipa(path):
    check_archive_size(path)
    with zipfile.ZipFile(path) as archive:
        entries = zip_entries(archive)
        plists = []
        for entry in entries:
            parts = PurePosixPath(entry.filename).parts
            if (len(parts) == 3 and parts[0] == 'Payload' and parts[1].endswith('.app')
                    and parts[2] == 'Info.plist' and '/'.join(parts) == entry.filename):
                plists.append(entry.filename)
        if len(plists) != 1:
            raise ValueError('IPA needs exactly one top-level app Info.plist')
        manifest = plistlib.loads(zip_member(archive, entries, plists[0]))
        app_parts = PurePosixPath(plists[0]).parts[:2]
        frameworks = set()
        for entry in entries:
            parts = PurePosixPath(entry.filename).parts
            if (len(parts) >= 4 and '..' not in parts and parts[:2] == app_parts
                    and parts[2] == 'Frameworks' and parts[3].endswith('.framework')):
                frameworks.add(parts[3])
    if not isinstance(manifest, dict):
        raise ValueError('expected an iOS Info.plist dictionary')
    transport = manifest.get('NSAppTransportSecurity')
    if not isinstance(transport, dict):
        transport = {}
    url_types = manifest.get('CFBundleURLTypes')
    schemes = set()
    if isinstance(url_types, list):
        for item in url_types:
            if isinstance(item, dict) and isinstance(item.get('CFBundleURLSchemes'), list):
                schemes.update(value.lower() for value in item['CFBundleURLSchemes'] if isinstance(value, str) and value)
    flags = ('NSAllowsArbitraryLoads', 'NSAllowsArbitraryLoadsInWebContent',
             'NSAllowsArbitraryLoadsForMedia', 'NSAllowsLocalNetworking')
    exceptions = transport.get('NSExceptionDomains')

    def boolean(record, key):
        value = record.get(key)
        return value if isinstance(value, bool) else None

    identifier = manifest.get('CFBundleIdentifier')
    return {
        'bundle_id': identifier if isinstance(identifier, str) else None,
        'ats_declared_flags': {key: boolean(transport, key) for key in flags},
        'ats_exception_domain_count': len(exceptions) if isinstance(exceptions, dict) else 0,
        'url_scheme_count': len(schemes),
        'file_sharing_declared': boolean(manifest, 'UIFileSharingEnabled'),
        'open_documents_in_place_declared': boolean(manifest, 'LSSupportsOpeningDocumentsInPlace'),
        'embedded_frameworks': sorted(frameworks),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', type=Path, help='a local .ipa')
    args = parser.parse_args()
    try:
        report = audit_ipa(args.path)
    except (OSError, ValueError, TypeError, zipfile.BadZipFile,
            plistlib.InvalidFileException, RecursionError, RuntimeError, OverflowError) as failure:
        print(f'ios plist audit failed: {failure}', file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=True, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

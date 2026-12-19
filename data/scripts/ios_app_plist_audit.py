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

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()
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


def as_findings(report, target):
    # The path is not part of a finding: the same app audited twice has to produce
    # the same report.
    target = report.get('bundle_id') or 'the app'
    """The plist flags that are actually risky, as findings.

    The audit produced one dict of facts, so NSAllowsArbitraryLoads: true - App
    Transport Security switched off entirely - read the same as any other field.
    """
    out = []
    flags = report.get('ats_declared_flags') or {}
    if flags.get('NSAllowsArbitraryLoads') is True:
        out.append(_contract.finding(
            title='App Transport Security is switched off',
            severity='high',
            kind='ios_ats_disabled',
            detail='NSAllowsArbitraryLoads is true, so any HTTP endpoint is allowed',
            checked='read NSAppTransportSecurity from the Info.plist of %s' % target,
            evidence_items=[_contract.evidence('plist', 'NSAllowsArbitraryLoads', 'true')],
            why_it_matters='Without ATS the app will talk to a plain-HTTP host, and so will '
                           'whoever is on the network path.',
            remediation='Scope the exception to the domains that need it.'))

    weaker = [key for key in ('NSAllowsArbitraryLoadsInWebContent',
                              'NSAllowsArbitraryLoadsForMedia',
                              'NSAllowsLocalNetworking')
              if flags.get(key) is True]
    if weaker:
        out.append(_contract.finding(
            title='App Transport Security is relaxed for %s' % ', '.join(weaker),
            severity='medium',
            kind='ios_ats_relaxed',
            detail=', '.join(weaker),
            checked='read NSAppTransportSecurity from the Info.plist of %s' % target,
            evidence_items=[_contract.evidence('plist', 'ATS', ', '.join(weaker))],
            why_it_matters='Each relaxation is a hole in the same wall.',
            remediation='Use NSExceptionDomains for the specific hosts instead.'))

    domains = report.get('ats_exception_domain_count') or 0
    if domains:
        out.append(_contract.finding(
            title='%d domain(s) are excepted from App Transport Security' % domains,
            severity='low',
            kind='ios_ats_exception',
            detail='NSExceptionDomains carries %d entr%s' % (domains,
                                                             'y' if domains == 1 else 'ies'),
            checked='read NSAppTransportSecurity from the Info.plist of %s' % target,
            evidence_items=[_contract.evidence('plist', 'NSExceptionDomains',
                                               str(domains))],
            why_it_matters='An exception is a host the app will talk to in the clear.',
            remediation='Remove the ones that no longer need it.'))

    if report.get('file_sharing_declared') is True:
        out.append(_contract.finding(
            title='App documents are exposed through file sharing',
            severity='medium',
            kind='ios_file_sharing',
            detail='UIFileSharingEnabled is true',
            checked='read the Info.plist of %s' % target,
            evidence_items=[_contract.evidence('plist', 'UIFileSharingEnabled', 'true')],
            why_it_matters='Anything the app writes to Documents is readable from a '
                           'connected computer.',
            remediation='Turn it off, or keep secrets out of Documents.'))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', type=Path, help='a local .ipa')
    args = parser.parse_args()
    try:
        report = audit_ipa(args.path)
    except (OSError, ValueError, TypeError, zipfile.BadZipFile,
            plistlib.InvalidFileException, RecursionError, RuntimeError, OverflowError) as failure:
        # The catalogue's contract for a refused file is exit 2 with the reason
        # on stderr and nothing on stdout, so a run that could not read the file
        # is never mistaken for a report.
        print('ios plist audit failed: %s' % failure, file=sys.stderr)
        return 2
    findings = as_findings(report, str(args.path))
    payload = _contract.report(
        tool='ios_app_plist_audit',
        target=report.get('bundle_id') or 'the app',
        status='completed',
        summary='%s: %d finding(s); ATS arbitrary loads=%s, exceptions=%s.' % (
            report.get('bundle_id') or args.path, len(findings),
            (report.get('ats_declared_flags') or {}).get('NSAllowsArbitraryLoads'),
            report.get('ats_exception_domain_count')),
        findings=findings,
        results=report,
        diagnostics=[],
        extra=dict(report, version='1.0.0'),
    )
    print(json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

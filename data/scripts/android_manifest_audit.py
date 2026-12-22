# CATEGORY: Build
"""Review the merged Android manifest of an APK you maintain.

Reads AndroidManifest.xml from a local APK (plain XML or compiled AXML) or a
decoded manifest XML file, and reports the declared package, SDK levels, the
debuggable / allowBackup / cleartext flags, and component counts grouped by
declared export status and intent-filter presence. Give it the same build's
network security XML with --network-config to summarise the cleartext policy.

Nothing is extracted to disk, no code in the input is run, and no network,
Android SDK or device is needed. null means not declared or not resolved.
"""
import argparse
import json
import struct
import sys
import xml.etree.ElementTree as ET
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
# It reads a manifest and sends nothing: the reading is its evidence, and the
# traffic counter is zero however much of the file it examined.
_contract.count_reads()
from pathlib import Path

ENTRY_LIMIT = 50_000
ARCHIVE_LIMIT = 512 * 1024 * 1024
METADATA_LIMIT = 2 * 1024 * 1024
ANDROID_NS = '{http://schemas.android.com/apk/res/android}'

# --- compiled Android XML (AXML) ------------------------------------------
# Layout reference: AOSP androidfw/ResourceTypes.h. Covers the structural
# subset this report needs: string pools, elements and their attributes.
# Resource IDs, styles, CDATA and resource-table references are not resolved.

NO_INDEX = 0xFFFFFFFF
XML, STRINGS, START, END = 0x0003, 0x0001, 0x0102, 0x0103


def _header(data, offset, limit):
    if offset + 8 > limit:
        raise ValueError('truncated Android XML chunk header')
    tag, header, size = struct.unpack_from('<HHI', data, offset)
    if header < 8 or header > size or offset + size > limit:
        raise ValueError('invalid Android XML chunk bounds')
    return tag, offset + header, offset + size


def _length(data, offset, end, utf8):
    width, bit, shift, fmt = (1, 0x80, 8, '<B') if utf8 else (2, 0x8000, 16, '<H')
    if offset + width > end:
        raise ValueError('truncated Android XML string length')
    head = struct.unpack_from(fmt, data, offset)[0]
    offset += width
    if head & bit:
        if offset + width > end:
            raise ValueError('truncated Android XML long string length')
        tail = struct.unpack_from(fmt, data, offset)[0]
        offset += width
        head = ((head & (bit - 1)) << shift) | tail
    return head, offset


def _pool(data, start, body, end):
    if body - start < 28:
        raise ValueError('invalid Android XML string pool header')
    count, styles, flags, strings_start, styles_start = struct.unpack_from('<5I', data, start + 8)
    strings = start + strings_start
    text_end = start + styles_start if styles_start else end
    if count > 50_000 or body + 4 * (count + styles) > strings or not strings <= text_end <= end:
        raise ValueError('invalid Android XML string pool bounds')
    utf8 = bool(flags & 0x100)
    cache = {}
    decode_budget = 4 * len(data)

    def read(index):
        nonlocal decode_budget
        if index == NO_INDEX:
            return None
        if index >= count:
            raise ValueError('invalid Android XML string index')
        offset = strings + struct.unpack_from('<I', data, body + 4 * index)[0]
        if offset in cache:
            return cache[offset]
        units, pos = _length(data, offset, text_end, utf8)
        if utf8:
            size, pos = _length(data, pos, text_end, utf8)
            terminator, encoding = b'\0', 'utf-8'
        else:
            size, terminator, encoding = 2 * units, b'\0\0', 'utf-16le'
        stop = pos + size
        if stop + len(terminator) > text_end or data[stop:stop + len(terminator)] != terminator:
            raise ValueError('invalid Android XML string bounds')
        if size > decode_budget:
            raise ValueError('Android XML string decode budget exceeded')
        decode_budget -= size
        cache[offset] = data[pos:stop].decode(encoding)
        return cache[offset]

    return read


def decode_axml(data):
    """Turn compiled Android binary XML into an ElementTree element."""
    tag, offset, limit = _header(data, 0, len(data))
    if tag != XML or limit != len(data):
        raise ValueError('expected Android binary XML')
    strings, root, stack, attrs = None, None, [], 0

    def qname(ns, name):
        uri, local = strings(ns), strings(name)
        if not local or len(local) > 1024 or (uri and len(uri) > 1024):
            raise ValueError('invalid Android XML qualified name')
        return f'{{{uri}}}{local}' if uri else local

    while offset < limit:
        tag, body, end = _header(data, offset, limit)
        if tag == STRINGS:
            if strings is not None:
                raise ValueError('multiple Android XML string pools')
            strings = _pool(data, offset, body, end)
        elif tag in (START, END):
            if strings is None or body - offset < 16 or end - body < (20 if tag == START else 8):
                raise ValueError('invalid Android XML node')
            name = qname(*struct.unpack_from('<II', data, body))
            if tag == END:
                if not stack or stack.pop().tag != name:
                    raise ValueError('unbalanced Android XML elements')
            else:
                start, stride, count = struct.unpack_from('<HHH', data, body + 8)
                attrs += count
                if (start < 20 or stride < 20 or body + start + stride * count > end
                        or len(stack) >= 96 or attrs > 40_000):
                    raise ValueError('invalid or oversized Android XML attribute table')
                element = ET.Element(name)
                for index in range(count):
                    loc = body + start + stride * index
                    ns, key, raw, width, reserved, kind, value = struct.unpack_from('<IIIHBBI', data, loc)
                    key = qname(ns, key)
                    if width < 8 or 12 + width > stride or reserved or key in element.attrib:
                        raise ValueError('invalid Android XML attribute value')
                    if kind == 0x12:
                        rendered = 'true' if value else 'false'
                    elif kind in (0x10, 0x11):
                        signed = value if value < 2**31 else value - 2**32
                        rendered = str(signed) if kind == 0x10 else hex(value)
                    elif kind in (0x01, 0x02, 0x07, 0x08):
                        rendered = f'@0x{value:08x}'
                    elif kind == 0x03:
                        rendered = strings(value)
                    else:
                        rendered = strings(raw)
                    if rendered is not None:
                        element.set(key, rendered)
                if stack:
                    stack[-1].append(element)
                elif root is None:
                    root = element
                else:
                    raise ValueError('multiple Android XML roots')
                stack.append(element)
        offset = end
    if stack or root is None:
        raise ValueError('incomplete Android XML tree')
    return root


# --- bounded archive and XML reading --------------------------------------

def bounded_read(path, limit=METADATA_LIMIT):
    if not path.is_file():
        raise ValueError('expected a regular file')
    with path.open('rb') as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError('file exceeds size limit')
    return data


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


def check_archive_size(path):
    if not path.is_file() or path.stat().st_size > ARCHIVE_LIMIT:
        raise ValueError('expected a regular ZIP archive of at most 512 MiB')


def xml(data):
    if data.startswith(b'\x03\x00'):
        return decode_axml(data)
    text = data.decode('utf-8-sig')
    if '\x00' in text or '<!DOCTYPE' in text or '<!ENTITY' in text:
        raise ValueError('expected UTF-8 XML without DTDs or custom entities')
    return ET.fromstring(text)


# --- the report ------------------------------------------------------------

def declared_flag(element, key, prefix=ANDROID_NS):
    if element is None:
        return None
    value = element.get(prefix + key)
    return {'true': True, 'false': False}.get(value)


EXPORTED_LIMIT = 200


def component_entry(kind, node):
    """One exported component, named, with what decides whether it is reachable.

    `permission` is the guard the manifest declares on the component itself; an
    empty value is the interesting one, because it means any app on the device
    can start it. `intent_filters` and `actions` say what it answers, and a
    provider's `authorities` is the name another app addresses it by.
    """
    filters = node.findall('intent-filter')
    actions = sorted({
        action.get(ANDROID_NS + 'name')
        for intent_filter in filters
        for action in intent_filter.findall('action')
        if action.get(ANDROID_NS + 'name')
    })
    entry = {
        'kind': kind,
        'name': node.get(ANDROID_NS + 'name'),
        'permission': node.get(ANDROID_NS + 'permission'),
        'intent_filters': len(filters),
        'actions': actions,
    }
    authorities = node.get(ANDROID_NS + 'authorities')
    if authorities:
        entry['authorities'] = authorities
    return entry


def network_summary(root):
    if root.tag != 'network-security-config':
        raise ValueError('expected an Android network-security-config XML root')
    return {
        'base_cleartext_traffic_declared': declared_flag(root.find('base-config'), 'cleartextTrafficPermitted', ''),
        'domain_config_count': len(list(root.iter('domain-config'))),
        'cleartext_enabled_config_count': sum(
            declared_flag(node, 'cleartextTrafficPermitted', '') is True
            for node in root.iter() if node.tag in ('base-config', 'domain-config')
        ),
        'debug_overrides_declared': root.find('debug-overrides') is not None,
    }


def audit_manifest(path, network_config=None):
    if path.suffix.lower() == '.apk':
        check_archive_size(path)
        with zipfile.ZipFile(path) as archive:
            manifest = zip_member(archive, zip_entries(archive), 'AndroidManifest.xml')
    else:
        manifest = bounded_read(path)
    root = xml(manifest)
    if root.tag != 'manifest':
        raise ValueError('expected an Android manifest XML root')
    app = root.find('application')
    if app is None:
        raise ValueError('manifest has no application element')
    sdk = root.find('uses-sdk')
    groups = {}
    for kind in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
        nodes = app.findall(kind)
        flags = [declared_flag(node, 'exported') for node in nodes]
        groups[kind] = {
            'explicitly_exported': sum(x is True for x in flags),
            'explicitly_unexported': sum(x is False for x in flags),
            'unset_or_unresolved': sum(x is None for x in flags),
            'with_intent_filters': sum(node.find('intent-filter') is not None for node in nodes),
            # A count is not something a reader can chase: "7 activities exported"
            # names nothing, and the two that matter are the two that are guarded
            # by no permission and answer any intent. Every exported component is
            # named here with what decides whether it is reachable - the
            # permission that guards it, the filters it answers, and its actions.
            'exported': [component_entry(kind, node) for kind, node, flag
                         in ((kind, node, flag) for node, flag in zip(nodes, flags))
                         if flag is True][:EXPORTED_LIMIT],
        }
    return {
        'package': root.get('package'),
        'min_sdk_declared': sdk.get(ANDROID_NS + 'minSdkVersion') if sdk is not None else None,
        'target_sdk_declared': sdk.get(ANDROID_NS + 'targetSdkVersion') if sdk is not None else None,
        'debuggable_declared': declared_flag(app, 'debuggable'),
        'allow_backup_declared': declared_flag(app, 'allowBackup'),
        'uses_cleartext_traffic_declared': declared_flag(app, 'usesCleartextTraffic'),
        'components': groups,
        'permissions': sorted(
            node.get(ANDROID_NS + 'name') for node in root.findall('uses-permission')
            if node.get(ANDROID_NS + 'name')
        ),
        'network_config_referenced': app.get(ANDROID_NS + 'networkSecurityConfig') is not None,
        'network_config_review': network_summary(xml(bounded_read(network_config))) if network_config else None,
    }


# Permissions that change what the app can do to the person using it, each with
# the reason it is on the list. The manifest audit read exported components,
# debuggable, backup and cleartext and never looked at permissions at all; this is
# the gap the APK analyser in his other repository covers with a longer map, and
# this list is the high-signal part of it, written here so the reason travels with
# the name rather than being implied.
SUSPICIOUS_PERMISSIONS = {
    'android.permission.READ_SMS': 'reads the user\'s text messages',
    'android.permission.RECEIVE_SMS': 'intercepts incoming text messages, including one-time codes',
    'android.permission.SEND_SMS': 'sends text messages from the user\'s number',
    'android.permission.READ_CALL_LOG': 'reads the call history',
    'android.permission.PROCESS_OUTGOING_CALLS': 'observes and can redirect outgoing calls',
    'android.permission.BIND_ACCESSIBILITY_SERVICE': 'reads and acts on everything on screen, including other apps',
    'android.permission.SYSTEM_ALERT_WINDOW': 'draws over other apps, which is how a tap is captured',
    'android.permission.REQUEST_INSTALL_PACKAGES': 'installs other packages',
    'android.permission.MANAGE_EXTERNAL_STORAGE': 'reads every file on shared storage',
    'android.permission.QUERY_ALL_PACKAGES': 'enumerates every app installed on the device',
    'android.permission.BIND_DEVICE_ADMIN': 'holds device-administrator rights',
    'android.permission.RECEIVE_BOOT_COMPLETED': 'starts itself at boot without being opened',
}

SEVERITY = {
    'debuggable': ('high', 'A debuggable build lets anyone with the device attach a '
                           'debugger and read the app memory, including tokens.'),
    'dangerous_permission': ('medium', 'The permission is one the app has to justify: it '
                             'reaches messages, calls, the screen, other packages or the whole '
                             'storage, and a review that never listed it could not ask why it is there.'),
    'allow_backup': ('medium', 'Backup exposes the app data directory to adb backup and '
                               'to cloud restore.'),
    'cleartext': ('medium', 'Cleartext traffic means anything on the network path can '
                            'read and change the traffic.'),
    'exported': ('medium', 'An exported component can be started by any app on the '
                           'device, with whatever intent it chooses.'),
}


def as_findings(report, target):
    # The path is not part of a finding: two runs over the same app in different
    # temp directories have to produce the same report.
    target = report.get('package') or 'the manifest'
    """The declared flags that are actually risky, as findings.

    Everything here was a fact in one dict: debuggable_declared: true sat beside
    package: com.example, so the adapter had no findings and a debuggable release
    build read as a clean audit.
    """
    out = []

    def add(kind, title, detail, label, excerpt):
        severity, why = SEVERITY[kind]
        out.append(_contract.finding(
            title=title,
            severity=severity,
            kind='android_%s' % kind,
            detail=detail,
            checked='read the manifest of %s' % target,
            evidence_items=[_contract.evidence('manifest', label, excerpt)],
            why_it_matters=why,
            remediation='Turn it off for a release build.',
        ))

    if report.get('debuggable_declared') is True:
        add('debuggable', 'Application is declared debuggable',
            'android:debuggable="true" in the manifest', 'debuggable', 'true')
    if report.get('allow_backup_declared') is True:
        add('allow_backup', 'Application allows backup',
            'android:allowBackup="true" in the manifest', 'allowBackup', 'true')
    if report.get('uses_cleartext_traffic_declared') is True:
        add('cleartext', 'Application allows cleartext traffic',
            'android:usesCleartextTraffic="true" in the manifest',
            'usesCleartextTraffic', 'true')

    components = report.get('components') or {}
    for kind in sorted(components):
        data = components.get(kind)
        if not isinstance(data, dict):
            continue
        for component in data.get('exported') or []:
            if not isinstance(component, dict):
                continue
            guard = component.get('permission')
            filters = component.get('intent_filters') or 0
            actions = component.get('actions') or []
            detail = '%s %s is declared exported' % (kind, component.get('name'))
            detail += ('; guarded by %s' % guard if guard
                       else '; no permission guards it, so any app on the device can start it')
            detail += ('; answers %d intent filter(s)%s' % (
                filters, (' for ' + ', '.join(actions)) if actions else '')
                if filters else '; declares no intent filter')
            if component.get('authorities'):
                detail += '; serves authorities %s' % component['authorities']
            add('exported', 'Exported %s: %s' % (kind, component.get('name')),
                detail, 'components', '%s %s' % (kind, component.get('name')))

    for permission in report.get('permissions') or []:
        why = SUSPICIOUS_PERMISSIONS.get(permission)
        if not why:
            continue
        add('dangerous_permission', 'App requests a permission that reaches the person using it',
            '%s: %s' % (permission, why), 'uses-permission', permission)

    review = report.get('network_config_review')
    if isinstance(review, dict):
        if review.get('base_cleartext_traffic_declared') is True:
            add('cleartext', 'Network security config permits cleartext traffic',
                'base-config sets cleartextTrafficPermitted="true"',
                'network config', 'base-config: true')
        count = review.get('cleartext_enabled_config_count') or 0
        if count and review.get('base_cleartext_traffic_declared') is not True:
            add('cleartext', 'Network security config enables cleartext for %d config(s)'
                % count, '%d domain config(s) permit cleartext' % count,
                'network config', str(count))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', type=Path, help='an APK, or a decoded AndroidManifest.xml')
    parser.add_argument('--network-config', type=Path,
                        help='decoded network security XML from the same build')
    args = parser.parse_args()
    try:
        report = audit_manifest(args.path, args.network_config)
    except (OSError, ValueError, TypeError, ET.ParseError, zipfile.BadZipFile,
            RecursionError, RuntimeError, OverflowError) as failure:
        # The catalogue's contract for a refused file is exit 2 with the reason
        # on stderr and nothing on stdout, so a run that could not read the file
        # is never mistaken for a report.
        print('android manifest audit failed: %s' % failure, file=sys.stderr)
        return 2
    findings = as_findings(report, str(args.path))
    payload = _contract.report(
        tool='android_manifest_audit',
        # The package names the app; the path a run happened to use does not, and
        # the same APK audited twice has to produce the same report.
        target=report.get('package') or 'the manifest',
        status='completed',
        summary='%s: %d finding(s); debuggable=%s, allowBackup=%s, cleartext=%s.' % (
            report.get('package') or args.path, len(findings),
            report.get('debuggable_declared'), report.get('allow_backup_declared'),
            report.get('uses_cleartext_traffic_declared')),
        findings=findings,
        results=report,
        diagnostics=[],
        extra=dict(report, version='1.0.0'),
    )
    print(json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

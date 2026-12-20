#!/usr/bin/env python3
'''DNS zone transfer (AXFR) tester.

Usage: python3 dns_axfr_tester.py <nameserver_ip> <domain> [port]

Asks a nameserver for the whole zone over TCP. An answer that contains records
is the finding: the server hands its zone to anyone who asks. A refusal is a
result too - the server answered and said no. A nameserver that never answered
is neither, and says so.
'''
import base64
import json
import os
import random
import socket
import struct
import sys

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

TIMEOUT = 10
MAX_MESSAGES = 5000
MAX_BYTES = 4 * 1024 * 1024

QTYPE_AXFR = 252
RCODES = {
    0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP',
    5: 'REFUSED', 9: 'NOTAUTH', 10: 'NOTZONE',
}
TYPES = {
    1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 13: 'HINFO', 15: 'MX',
    16: 'TXT', 28: 'AAAA', 33: 'SRV', 39: 'DNAME', 43: 'DS', 46: 'RRSIG',
    47: 'NSEC', 48: 'DNSKEY', 52: 'TLSA', 257: 'CAA',
}


def build_axfr_query(domain):
    """An AXFR query for `domain`, with a random transaction id."""
    tx_id = random.randint(0, 0xFFFF)
    header = struct.pack('!HHHHHH', tx_id, 0x0100, 1, 0, 0, 0)
    qname = b''.join(bytes([len(label)]) + label.encode('idna')
                     for label in domain.rstrip('.').split('.')) + b'\x00'
    return tx_id, header + qname + struct.pack('!HH', QTYPE_AXFR, 1)


def send_axfr(nameserver, domain, timeout=TIMEOUT, port=53):
    """Returns (messages, bytes_read). Each message is one DNS message."""
    tx_id, query = build_axfr_query(domain)
    messages, total = [], 0
    with socket.create_connection((nameserver, port), timeout=timeout) as sock:
        sock.sendall(struct.pack('!H', len(query)) + query)
        while len(messages) < MAX_MESSAGES and total < MAX_BYTES:
            length_bytes = sock.recv(2)
            if len(length_bytes) < 2:
                break
            (length,) = struct.unpack('!H', length_bytes)
            chunk = b''
            while len(chunk) < length:
                part = sock.recv(length - len(chunk))
                if not part:
                    break
                chunk += part
            if not chunk:
                break
            messages.append(chunk)
            total += len(chunk)
            # The transfer ends with the closing SOA: the second message whose
            # answer count is one and whose type is SOA.
            if len(chunk) >= 12:
                ancount = struct.unpack('!H', chunk[6:8])[0]
                if ancount == 1 and _first_answer_type(chunk) == 6 and len(messages) > 1:
                    break
    return messages, total


def _read_name(data, offset):
    """Read a (possibly compressed) name. Returns (name, next_offset)."""
    labels, jumped, next_offset, hops = [], False, offset, 0
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack('!H', data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            hops += 1
            if hops > 32:
                break
            continue
        labels.append(data[offset + 1:offset + 1 + length].decode('latin-1'))
        offset += 1 + length
        if not jumped:
            next_offset = offset
    return '.'.join(labels), next_offset


def _first_answer_type(message):
    try:
        _, offset = _read_name(message, 12)
        offset += 4  # qtype, qclass
        _, offset = _read_name(message, offset)
        return struct.unpack('!H', message[offset:offset + 2])[0]
    except (struct.error, IndexError):
        return None


def parse_message(message, records):
    """Collect (name, type) from one message's answer section."""
    if len(message) < 12:
        return
    _, _, qdcount, ancount, nscount, arcount = struct.unpack('!HHHHHH', message[:12])
    rcode = struct.unpack('!H', message[2:4])[0] & 0x000F
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(message, offset)
        offset += 4
    for _ in range(ancount + nscount + arcount):
        name, offset = _read_name(message, offset)
        if offset + 10 > len(message):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack('!HHIH', message[offset:offset + 10])
        offset += 10 + rdlength
        records.append({'name': name, 'type': TYPES.get(rtype, 'TYPE%d' % rtype)})
    return rcode


def inspect(messages):
    """Returns (records, rcode) for the transfer as a whole."""
    records, rcode = [], 0
    for message in messages:
        got = parse_message(message, records)
        if got is not None:
            rcode = got
    return records, rcode


def as_findings(records, domain, nameserver):
    names = sorted({row['name'] for row in records if row['name']})
    kinds = sorted({row['type'] for row in records})
    sample = _contract.cap_list(names)[0]
    return [_contract.finding(
        title='Nameserver transfers the %s zone to anyone who asks' % domain,
        severity='high',
        kind='dns_axfr_allowed',
        detail='AXFR from %s returned %d record(s) covering %d name(s) (%s)'
               % (nameserver, len(records), len(names), ', '.join(kinds)),
        checked='sent one AXFR query for %s over TCP to %s:53' % (domain, nameserver),
        evidence_items=[_contract.evidence(
            'dns', 'zone contents',
            ', '.join('%s %s' % (row['name'], row['type']) for row in records[:20]))],
        why_it_matters='A zone transfer hands over every hostname in the domain, including '
                       'the internal and staging names nobody meant to publish.',
        remediation='Restrict AXFR to the secondary nameservers by IP, or disable it.',
    )], sample


def main():
    if len(sys.argv) not in (3, 4):
        _contract.emit(_contract.not_checked(
            tool='dns_axfr_tester', target=None,
            reason='usage: <nameserver_ip> <domain>', check='request'))
    nameserver, domain = sys.argv[1], sys.argv[2]
    port = int(sys.argv[3]) if len(sys.argv) == 4 else 53
    try:
        messages, total = send_axfr(nameserver, domain, port=port)
    except (OSError, socket.timeout) as failure:
        _contract.emit(_contract.not_checked(
            tool='dns_axfr_tester', target='%s:%s' % (nameserver, domain),
            reason='the nameserver did not answer on port 53: %s' % failure,
            check='connect'))
    if not messages:
        _contract.emit(_contract.not_checked(
            tool='dns_axfr_tester', target='%s:%s' % (nameserver, domain),
            reason='the connection closed without a DNS message', check='transfer'))

    records, rcode = inspect(messages)
    if rcode != 0:
        # The server answered and refused. That is a result: nothing to report,
        # and the refusal is worth recording.
        _contract.emit(_contract.report(
            tool='dns_axfr_tester', target='%s:%s' % (nameserver, domain),
            status='completed',
            summary='%s:%s: no findings; the transfer was refused with %s.'
                    % (nameserver, domain, RCODES.get(rcode, 'RCODE %d' % rcode)),
            findings=[],
            results={'rcode': rcode, 'rcode_name': RCODES.get(rcode, 'RCODE %d' % rcode),
                     'records': 0, 'bytes': total},
        ))
    if not records:
        # An answer with no records is not a transfer: nothing was handed over.
        _contract.emit(_contract.report(
            tool='dns_axfr_tester', target='%s:%s' % (nameserver, domain),
            status='completed',
            summary='%s:%s: no findings; the answer carried no records.' % (nameserver, domain),
            findings=[],
            results={'rcode': rcode, 'records': 0, 'messages': len(messages), 'bytes': total},
        ))
    findings, names = as_findings(records, domain, nameserver)
    payload = _contract.report(
        tool='dns_axfr_tester', target='%s:%s' % (nameserver, domain),
        status='completed',
        summary='%s:%s: %d finding(s); the transfer returned %d record(s) over %d message(s).'
                % (nameserver, domain, len(findings), len(records), len(messages)),
        findings=findings,
        results={
            'records': len(records),
            'names': names,
            'name_count': len({row['name'] for row in records if row['name']}),
            'types': sorted({row['type'] for row in records}),
            'messages': len(messages),
            'bytes': total,
            'rcode': rcode,
        },
    )
    _contract.emit(payload)


if __name__ == '__main__':
    main()

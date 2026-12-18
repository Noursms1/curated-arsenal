#!/usr/bin/env python3
'''IPv6 range port scanner.

Usage: python3 ipv6_range_port_scanner.py <cidr> <port1,port2,...>

TCP-connects one port list across every host in an IPv6 range. A /64 holds 2^64
addresses, so the host walk is capped and the report says how much was covered.
'''
import ipaddress
import json
import os
import socket
import sys

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

TIMEOUT = 1
MAX_HOSTS = 1024
MAX_PAIRS = 5000


def parse_ports(text):
    ports = []
    for piece in (text or '').split(','):
        piece = piece.strip()
        if not piece.isdigit():
            return None, piece
        port = int(piece)
        if not 0 < port < 65536:
            return None, piece
        ports.append(port)
    return ports, None


def scan_range(net, ports, host_limit=MAX_HOSTS):
    """Returns (open_pairs, attempted, hosts_seen)."""
    opened, attempted, hosts_seen = [], 0, 0
    for ip in net.hosts():
        if hosts_seen >= host_limit:
            break
        hosts_seen += 1
        for port in ports:
            if attempted >= MAX_PAIRS:
                break
            attempted += 1
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            try:
                sock.connect((str(ip), port))
                opened.append({'host': str(ip), 'port': port})
            except OSError:
                pass
            finally:
                sock.close()
    return opened, attempted, hosts_seen


def as_findings(opened):
    findings = []
    for pair in opened:
        findings.append(_contract.finding(
            title='IPv6 host accepts TCP on port %d' % pair['port'],
            severity='low',
            kind='ipv6_open_port',
            detail='[%s]:%d accepted a TCP connection' % (pair['host'], pair['port']),
            checked='TCP-connected to [%s]:%d' % (pair['host'], pair['port']),
            evidence_items=[_contract.evidence(
                'tcp', '[%s]:%d' % (pair['host'], pair['port']), 'connection accepted')],
            why_it_matters='An open port on a host in this range is reachable surface; '
                           'the service behind it decides how much that matters.',
            remediation='Confirm the host is in scope and identify the service on the port.',
        ))
    return findings


def main():
    if len(sys.argv) != 3:
        _contract.emit(_contract.not_checked(
            tool='ipv6_range_port_scanner', target=None,
            reason='usage: <cidr> <port1,port2,...>', check='request'))
    cidr, port_text = sys.argv[1], sys.argv[2]
    try:
        net = ipaddress.IPv6Network(cidr, strict=False)
    except ValueError as failure:
        _contract.emit(_contract.not_checked(
            tool='ipv6_range_port_scanner', target=cidr,
            reason='%s is not an IPv6 network: %s' % (cidr, failure), check='request'))
    ports, bad = parse_ports(port_text)
    if not ports:
        _contract.emit(_contract.not_checked(
            tool='ipv6_range_port_scanner', target=cidr,
            reason='%r is not a port list' % (bad if bad is not None else port_text),
            check='request'))

    opened, attempted, hosts_seen = scan_range(net, ports)
    findings = as_findings(opened)
    diagnostics = []
    total = net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses
    if total > hosts_seen:
        diagnostics.append({
            'check': 'range',
            'message': 'the range holds %d usable address(es); the first %d were scanned'
                       % (total, hosts_seen),
        })
    if attempted >= MAX_PAIRS:
        diagnostics.append({
            'check': 'cap',
            'message': 'stopped after %d connection attempts' % MAX_PAIRS,
        })
    by_port = {}
    for pair in opened:
        by_port.setdefault(str(pair['port']), []).append(pair['host'])
    note = '%d host(s) x %d port(s), %d attempt(s), %d open' % (
        hosts_seen, len(ports), attempted, len(opened))
    payload = _contract.report(
        tool='ipv6_range_port_scanner',
        target=str(net),
        status='completed',
        summary=_contract.summary_line(str(net), findings, note, diagnostics),
        findings=findings,
        results={
            'by_port': {port: _contract.cap_list(hosts)[0] for port, hosts in by_port.items()},
            'ports': ports,
            'hosts_scanned': hosts_seen,
            'attempts': attempted,
            'usable_addresses': total,
        },
        diagnostics=diagnostics,
    )
    _contract.emit(payload)


if __name__ == '__main__':
    main()

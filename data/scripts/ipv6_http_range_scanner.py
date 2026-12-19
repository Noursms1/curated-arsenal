'''IPv6 HTTP scanner.

Scans an IPv6 network for hosts that answer an HTTP GET request.

An IPv6 range is not a list of 254 addresses: a /64 holds 2^64 of them, so the
old loop over net.hosts() never finished on any real target. The scan is capped
now and the report says how much of the range it covered.
'''
import ipaddress
import json
import os
import re
import sys

import requests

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
MAX_HOSTS = 4096

TITLE = re.compile(r'<title[^>]*>(.*?)</title>', re.IGNORECASE | re.DOTALL)


def page_title(text):
    match = TITLE.search(text or '')
    if not match:
        return ''
    return ' '.join(match.group(1).split())


def scan(net, limit=MAX_HOSTS):
    """Send one GET to each host, up to the cap. Returns (responsive, silent, seen)."""
    responsive, silent, seen = [], 0, 0
    for ip in net.hosts():
        if seen >= limit:
            break
        seen += 1
        try:
            resp = requests.get('http://[%s]/' % ip, timeout=TIMEOUT, verify=False)
        except requests.RequestException:
            silent += 1
            continue
        if resp.status_code < 400:
            responsive.append({
                'host': str(ip),
                'status': resp.status_code,
                'server': resp.headers.get('Server', ''),
                'title': page_title(resp.text),
            })
        else:
            silent += 1
    return responsive, silent, seen


def as_findings(responsive):
    findings = []
    for host in responsive:
        detail = 'HTTP %s from http://[%s]/' % (host['status'], host['host'])
        if host['server']:
            detail += ', server %s' % host['server']
        if host['title']:
            detail += ', title %r' % host['title']
        findings.append(_contract.finding(
            title='IPv6 host answers HTTP',
            severity='low',
            kind='ipv6_http_host',
            detail=detail,
            checked='sent one HTTP GET to http://[%s]/' % host['host'],
            evidence_items=[_contract.evidence(
                'http', host['host'],
                'HTTP %s; server: %s; title: %s' % (
                    host['status'], host['server'] or '(none)', host['title'] or '(none)'))],
            why_it_matters='A host in this range runs a web server, so it is part of the '
                           'reachable surface and is worth looking at by name.',
            remediation='Confirm the host belongs in scope, then review what it serves.',
        ))
    return findings


def main():
    args = [arg for arg in sys.argv[1:] if not arg.startswith('--')]
    limit = MAX_HOSTS
    for arg in sys.argv[1:]:
        if arg.startswith('--limit='):
            limit = max(1, min(MAX_HOSTS, int(arg.split('=', 1)[1] or 0) or MAX_HOSTS))
    if not args:
        _contract.emit(_contract.not_checked(
            tool='ipv6_http_range_scanner', target=None,
            reason='no IPv6 network was given',
            check='request'))
    try:
        net = ipaddress.IPv6Network(args[0], strict=False)
    except ValueError as failure:
        _contract.emit(_contract.not_checked(
            tool='ipv6_http_range_scanner', target=args[0],
            reason='%s is not an IPv6 network: %s' % (args[0], failure),
            check='request'))

    responsive, silent, seen = scan(net, limit)
    findings = as_findings(responsive)
    diagnostics = []
    total = net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses
    if total > seen:
        diagnostics.append({
            'check': 'range',
            'message': 'the range holds %d usable address(es); the first %d were scanned'
                       % (total, seen),
        })
    note = '%d host(s) scanned, %d answered HTTP, %d silent' % (seen, len(responsive), silent)
    payload = _contract.report(
        tool='ipv6_http_range_scanner',
        target=str(net),
        status='completed',
        summary=_contract.summary_line(str(net), findings, note, diagnostics),
        findings=findings,
        results={
            'responsive': _contract.cap_list(responsive)[0],
            'scanned': seen,
            'silent': silent,
            'usable_addresses': total,
        },
        diagnostics=diagnostics,
    )
    _contract.emit(payload)


if __name__ == '__main__':
    main()

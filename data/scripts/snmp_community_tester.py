import os
import sys, json, socket, argparse, random, struct

# The agent port is overridable so a control can run an unprivileged responder:
# binding UDP/161 needs root, and without a control the tool could not be proven
# to tell "no agent" from "no such community".
SNMP_PORT = int(os.environ.get("ARSENAL_SNMP_PORT", "161"))

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

def encode_length(length):
    if length < 0x80:
        return bytes([length])
    else:
        len_bytes = []
        while length:
            len_bytes.insert(0, length & 0xFF)
            length >>= 8
        return bytes([0x80 | len(len_bytes)] + len_bytes)

def encode_integer(value):
    # Encode as signed integer
    if value == 0:
        content = b"\x00"
    else:
        # big‑endian, minimal length
        content = b""
        while value:
            content = bytes([value & 0xFF]) + content
            value >>= 8
        # if the highest bit is set, prepend 0x00 to indicate positive number
        if content[0] & 0x80:
            content = b"\x00" + content
    return b"\x02" + encode_length(len(content)) + content

def encode_octet_string(data: bytes):
    return b"\x04" + encode_length(len(data)) + data

def encode_null():
    return b"\x05\x00"

def encode_oid(oid_str: str):
    # OID like '1.3.6.1.2.1.1.1.0'
    parts = [int(p) for p in oid_str.split('.')]
    if len(parts) < 2:
        raise ValueError('Invalid OID')
    first_byte = 40 * parts[0] + parts[1]
    encoded = bytes([first_byte])
    for sub_id in parts[2:]:
        if sub_id < 0x80:
            encoded += bytes([sub_id])
        else:
            # base‑128 encoding
            sub_bytes = []
            while sub_id:
                sub_bytes.insert(0, (sub_id & 0x7F) | 0x80)
                sub_id >>= 7
            sub_bytes[-1] &= 0x7F  # clear MSB of last byte
            encoded += bytes(sub_bytes)
    return b"\x06" + encode_length(len(encoded)) + encoded

def build_snmp_get(community: str, request_id: int) -> bytes:
    # OID for sysDescr.0
    oid = encode_oid('1.3.6.1.2.1.1.1.0')
    varbind = b"\x30" + encode_length(len(oid) + len(encode_null())) + oid + encode_null()
    varbind_list = b"\x30" + encode_length(len(varbind)) + varbind
    pdu_body = (
        encode_integer(request_id) +
        encode_integer(0) +               # error-status
        encode_integer(0) +               # error-index
        varbind_list
    )
    pdu = b"\xA0" + encode_length(len(pdu_body)) + pdu_body
    version = encode_integer(0)  # SNMPv1
    community_enc = encode_octet_string(community.encode())
    message_body = version + community_enc + pdu
    message = b"\x30" + encode_length(len(message_body)) + message_body
    return message

def test_community(target_ip: str, community: str, timeout: float = 2.0):
    """Returns (answered, accepted).

    The two are not the same: an agent that never answers and an agent that
    refuses the community string both used to come back as False, so a silent
    target read as "no working community".
    """
    request_id = random.randint(0, 0x7fffffff)
    packet = build_snmp_get(community, request_id)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (target_ip, SNMP_PORT))
            data, _ = sock.recvfrom(4096)
    except socket.timeout:
        return False, False
    except OSError:
        return False, False
    # Very basic validation: response must start with 0x30 (SEQUENCE)
    return True, data.startswith(b"\x30")


DEFAULT_COMMUNITIES = {"public", "private", "cable-docsis", "internal"}


def as_findings(accepted):
    findings = []
    for community in accepted:
        default = community.lower() in DEFAULT_COMMUNITIES
        findings.append(_contract.finding(
            title='SNMP accepts the community string %r' % community,
            severity='high' if default else 'medium',
            kind='snmp_default_community' if default else 'snmp_community_accepted',
            detail='the agent answered a sysDescr.0 GET with community %r' % community,
            checked='sent one SNMPv1 GET for sysDescr.0 with community %r' % community,
            evidence_items=[_contract.evidence(
                'snmp', 'community', '%r answered with a SEQUENCE' % community)],
            why_it_matters='Anyone who can read SNMP sees the device configuration, '
                           'interfaces and neighbours, and a default string is the first '
                           'thing anyone tries.',
            remediation='Remove the default community, set a long unique string, and '
                        'restrict UDP/161 to the monitoring host.',
        ))
    return findings

def main():
    parser = argparse.ArgumentParser(description='SNMP community string tester')
    parser.add_argument('target', help='IP address of the SNMP agent')
    parser.add_argument('communities', help='Comma-separated list of community strings to test')
    args = parser.parse_args()

    target = args.target
    community_list = [c.strip() for c in args.communities.split(',') if c.strip()]
    if not community_list:
        _contract.emit(_contract.not_checked(
            tool='snmp_community_tester', target=target,
            reason='no community string was given', check='request'))

    accepted, answered = [], 0
    for community in community_list:
        got_answer, works = test_community(target, community)
        if got_answer:
            answered += 1
        if works:
            accepted.append(community)

    results = {
        'communities_tried': _contract.cap_list(community_list)[0],
        'accepted': _contract.cap_list(accepted)[0],
        'answered': answered,
        'tested': len(community_list),
    }
    if not answered:
        _contract.emit(_contract.not_checked(
            tool='snmp_community_tester', target=target,
            reason='no SNMP agent answered on UDP/161 (%d community string(s) tried)'
                   % len(community_list),
            check='request', results=results))
    findings = as_findings(accepted)
    note = '%d of %d community string(s) answered, %d accepted' % (
        answered, len(community_list), len(accepted))
    _contract.emit(_contract.report(
        tool='snmp_community_tester', target=target, status='completed',
        summary=_contract.summary_line(target, findings, note),
        findings=findings, results=results))


if __name__ == '__main__':
    main()

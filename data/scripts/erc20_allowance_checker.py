import sys
import json
import requests
from urllib.parse import urljoin

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402
import _tls

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

def build_allowance_data(owner: str, spender: str) -> str:
    """تُعيد بيانات الـ calldata لتابع allowance(address,address) في ERC20.
    يتم ترميز العناوين إلى 32 بايت كلًّا مع بادئة 0x.
    """
    method_id = '0xdd62ed3e'  # keccak256('allowance(address,address)')[:4]
    owner = owner.lower().replace('0x', '').rjust(64, '0')
    spender = spender.lower().replace('0x', '').rjust(64, '0')
    return method_id + owner + spender

def query_allowance(rpc_url: str, token: str, owner: str, spender: str) -> int:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [
            {
                "to": token,
                "data": build_allowance_data(owner, spender)
            },
            "latest"
        ]
    }
    try:
        resp = requests.post(rpc_url, json=payload, timeout=10, verify=_tls.verify())
        resp.raise_for_status()
        result = resp.json()
        hex_val = result.get('result', '0x0')
        return int(hex_val, 16)
    except Exception as e:
        # في حالة الفشل نعيد -1 للإشارة إلى الخطأ
        return -1

def main():
    """تشغيل الأداة من سطر الأوامر.
    الاستخدام: python erc20_allowance_checker.py <rpc_url> <token_address> <owner_address> <spender_address>
    """
    _tls.consume()
    if len(sys.argv) != 5:
        _contract.emit(_contract.not_checked(
            tool="erc20_allowance_checker", target=None,
            reason="usage: <rpc_url> <token_address> <owner_address> <spender_address>",
            check="input"))

    rpc_url, token, owner, spender = sys.argv[1:5]
    allowance = query_allowance(rpc_url, token, owner, spender)
    if allowance < 0:
        # The query failed. The old output printed allowance -1 as if it were a
        # number the chain returned.
        _contract.emit(_contract.not_checked(
            tool="erc20_allowance_checker", target=token,
            reason="the RPC endpoint did not answer the allowance call", check="rpc"))

    findings = []
    unlimited = allowance >= 2 ** 255
    if unlimited:
        # An unlimited approval is the thing worth reporting: whoever holds the
        # spender key can move the whole balance, forever.
        findings.append(_contract.finding(
            title="Unlimited token approval to %s" % spender,
            severity="medium",
            kind="erc20_unlimited_approval",
            detail="the allowance is the maximum uint256, so the spender can move the "
                   "whole balance",
            checked="read allowance(owner, spender) on %s through %s" % (token, rpc_url),
            evidence_items=[_contract.evidence(
                "chain", "allowance", "2**256-1 (unlimited) for spender %s" % spender)],
            why_it_matters="An unlimited approval survives until it is revoked, so a "
                           "compromised spender drains the wallet whenever it likes.",
            remediation="Approve the amount you need, or revoke the approval after use.",
        ))
    _contract.emit(_contract.report(
        tool="erc20_allowance_checker",
        target=token,
        status="completed",
        summary=("%s: allowance to %s is %s." % (token, spender,
                                                 "unlimited" if unlimited else allowance)),
        findings=findings,
        results={"token": token, "owner": owner, "spender": spender,
                 "allowance": allowance, "unlimited": unlimited},
        diagnostics=[],
        extra={"version": "1.0.0"},
    ))

if __name__ == "__main__":
    main()

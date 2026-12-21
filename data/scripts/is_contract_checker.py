'''Check if an Ethereum address is a contract by querying a public JSON-RPC endpoint.'''
import os
import sys, json, requests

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

def is_contract(address):
    """True when the address holds code, False when it does not, None when the
    node could not be asked. The old version returned False on any error, so a
    node that was down looked like an address that is not a contract."""
    payload = {
        "jsonrpc": "2.0",
        "method": "eth_getCode",
        "params": [address, "latest"],
        "id": 1
    }
    try:
        resp = requests.post(
            # The endpoint is overridable so a control can answer eth_getCode
            # with a value we chose: without that, this tool could only be
            # pointed at a public chain and never proven either way.
            os.environ.get("ARSENAL_RPC_URL", "https://cloudflare-eth.com"),
            json=payload,
            timeout=10,
            verify=_tls.verify()
        )
        resp.raise_for_status()
        result = resp.json()
        code = result.get("result", "")
        return code != "0x", code
    except Exception:
        return None, ""

def main():
    _tls.consume()
    if len(sys.argv) > 1:
        addr = sys.argv[1].strip()
    else:
        addr = sys.stdin.read().strip()
    if not addr.startswith("0x") or len(addr) != 42:
        _contract.emit(_contract.not_checked(
            tool="is_contract_checker", target=addr,
            reason="not an Ethereum address (expected 0x and 40 hex characters)",
            check="input"))
    is_ctr, code = is_contract(addr)
    if is_ctr is None:
        _contract.emit(_contract.not_checked(
            tool="is_contract_checker", target=addr,
            reason="the JSON-RPC endpoint did not answer", check="rpc"))
    shown, note = _contract.cap_text(code, 400)
    _contract.emit(_contract.report(
        tool="is_contract_checker",
        target=addr,
        status="completed",
        summary="%s %s." % (addr, "holds contract code" if is_ctr
                            else "holds no code (an externally owned account)"),
        findings=[],
        results={"address": addr, "is_contract": is_ctr, "code": shown, "code_note": note},
        diagnostics=[],
        extra={"version": "1.0.0"},
    ))

if __name__ == "__main__":
    main()

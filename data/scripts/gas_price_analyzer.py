import os
import sys
import json
import requests
from datetime import datetime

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

def fetch_eth_gas_prices():
    """جلب أسعار الغاز من ethgasstation.info وتوحيد الوحدات إلى Gwei"""
    # Overridable so a control can answer with a price we chose: a gas oracle is
    # a public service with no way to ask it for a specific value.
    url = os.environ.get("ARSENAL_GAS_API", "https://ethgasstation.info/api/ethgasAPI.json")
    try:
        resp = requests.get(url, timeout=10, verify=_tls.verify())
        resp.raise_for_status()
        data = resp.json()
        # القيم في ethgasstation مضروبة في 10
        safe_low = data.get('safeLow') / 10.0
        average = data.get('average') / 10.0
        fast = data.get('fast') / 10.0
        return {
            "safeLow": safe_low,
            "average": average,
            "fast": fast,
            "timestamp": datetime.utcnow().isoformat() + 'Z'
        }
    except Exception as e:
        return {"error": str(e)}

def main():
    # قراءة السلسلة المطلوبة من سطر الأوامر (حاليًا يدعم فقط eth)
    chain = "eth"
    _tls.consume()
    if len(sys.argv) > 1:
        chain = sys.argv[1].lower()
    if chain != "eth":
        _contract.emit(_contract.not_checked(
            tool="gas_price_analyzer", target=chain,
            reason="only eth is supported by this tool", check="input"))

    result = fetch_eth_gas_prices()
    if result.get("error"):
        # A bare {"error": ...} with exit 0 read as a price table.
        _contract.emit(_contract.not_checked(
            tool="gas_price_analyzer", target="eth",
            reason="the gas oracle did not answer: %s" % result["error"], check="fetch"))
    # Prices are a fact: they go in results, and findings stays empty.
    _contract.emit(_contract.report(
        tool="gas_price_analyzer",
        target="eth",
        status="completed",
        summary="eth gas: safe low %s gwei, average %s gwei, fast %s gwei."
                % (result.get("safeLow"), result.get("average"), result.get("fast")),
        findings=[],
        results=result,
        diagnostics=[],
        extra={"version": "1.0.0"},
    ))

if __name__ == "__main__":
    main()

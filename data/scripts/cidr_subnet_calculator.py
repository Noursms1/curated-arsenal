"""CIDR Subnet Calculator
Calculates network details for a given CIDR.
"""
import sys, json, ipaddress

def main():
    if len(sys.argv) > 1:
        cidr = sys.argv[1]
    else:
        cidr = sys.stdin.read().strip()
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        total = net.num_addresses
        if net.version == 4 and total > 2:
            usable = total - 2
            first = str(net.network_address + 1)
            last = str(net.broadcast_address - 1)
        elif net.version == 4:
            usable = total
            first = str(net.network_address)
            last = str(net.broadcast_address)
        elif net.prefixlen == 128:
            usable = total
            first = str(net.network_address)
            last = str(net.broadcast_address)
        elif net.prefixlen == 127:
            usable = total
            first = str(net.network_address)
            last = str(net.broadcast_address)
        else:
            usable = total
            first = str(net.network_address + 1)
            last = str(net.broadcast_address)
        result = {
            "cidr": cidr,
            "network": str(net.network_address),
            "netmask": str(net.netmask),
            "broadcast": str(net.broadcast_address),
            "first_host": first,
            "last_host": last,
            "total_hosts": usable
        }
    except Exception as e:
        result = {"error": str(e)}
    print(json.dumps(result, ensure_ascii=False))

if __name__ == "__main__":
    main()

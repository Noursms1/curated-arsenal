#!/usr/bin/env python3
"""IPv6 range port scanner.

Usage: python3 ipv6_port_scanner.py <cidr> <port1,port2,...>
Prints JSON list of reachable IPs per port.
"""
import sys, json, socket, ipaddress

def scan_range(cidr, ports):
    results = {}
    net = ipaddress.IPv6Network(cidr, strict=False)
    for port in ports:
        open_ips = []
        for ip in net.hosts():
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.settimeout(1)
            try:
                s.connect((str(ip), port))
                open_ips.append(str(ip))
            except Exception:
                pass
            finally:
                s.close()
        results[str(port)] = open_ips
    return results

def main():
    if len(sys.argv) != 3:
        print(json.dumps({"error":"Usage: <cidr> <port1,port2,...>"}))
        sys.exit(1)
    cidr = sys.argv[1]
    ports = [int(p) for p in sys.argv[2].split(',') if p.strip().isdigit()]
    out = scan_range(cidr, ports)
    print(json.dumps(out))

if __name__ == "__main__":
    main()

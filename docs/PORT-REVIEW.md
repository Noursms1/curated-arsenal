# Hardcoded ports and hosts: what is a defect and what is correct

A literal port or host in a tool is not automatically wrong. The question this
review asks is narrower: **does the tool connect to a host or port the caller did
not give it?** That is the defect, because it means a check can touch something
outside what the operator authorised.

## Fixed in this pass

| tool | what it did | why that is a defect | fix |
|---|---|---|---|
| `port_scanner_v41_final` | always walked its common-port table | on a host we do not own it sweeps past what we may touch, and a control gets no closed port to test | `--ports` narrows it |
| `advanced_scanner` | same, plus a literal 443 in its SSL check | same | `ARSENAL_SCAN_PORTS` |
| `ipv6_http_range_scanner` | built `http://[addr]/` with no port | the only control possible was a listener on 80, which an unprivileged process cannot bind | `--port=` |
| `snmp_community_tester` | always UDP/161 | same, and no control could run unprivileged | `ARSENAL_SNMP_PORT` |
| `dns_axfr_tester` | always TCP/53 | same | optional port argument, 53 still the default |

## Correct, and deliberately left alone

| tool | literal | why it stays |
|---|---|---|
| `crtsh`, `subenum`, `subenum1`, `subdomain_archive_fetcher` | `crt.sh`, `web.archive.org`, `urlscan.io` | these are the source the tool queries; the target is the domain, and the endpoint is the API |
| `subenum1`, `subdomain_takeover` | `haveibeenpwned.com`, `otx.alienvault.com` | API endpoints |
| `access_control`, `smart_contract_scanner` | `api.etherscan.io` | API endpoint |
| `malware_analyzer` | `www.virustotal.com` | API endpoint |
| `ssrf_*`, `cloud_metadata_*` | `169.254.169.254` | this is the payload sent to the target the caller named, not a destination of the tool's own |
| `tls_analysis`, `dns_records_enumerator` and others | `example.com`, `127.0.0.1`, `x.ai`, `httpbin.org` | fixtures inside self-tests and documentation strings |

`advanced_domain_scanner_v2` had the same defect - it walked its own common-port
table - and is now fixed the same way, through `ARSENAL_SCAN_PORTS`.

## Not finished

None known in `data/scripts`. A new tool that opens a socket to a host the caller
did not name belongs in the table above.

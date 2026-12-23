# The class library

A finding is incomplete until six things exist: **class** (mapped to a published
taxonomy, never a name we made up), **detection** (the check that fires), **proof**
(the control plus the stored request and response, hashed), **exploitation** (what the
attacker gets, demonstrated rather than described), **remediation** (the specific fix),
and **acceptance** (whether the program pays for this class or closes it as
informative).

A record with the first three but not the fourth is a **lead**, and the record says
so. Every class in this version is a lead: the detections exist and are proven on
planted cases, and no exploitation path has been demonstrated yet.

## What each class has

| class | taxonomy | detection | proof | exploitation | remediation | acceptance | state |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `subdomain_takeover` | h1_weakness Subdomain Takeover, owasp_wstg WSTG-CONF-10 | yes | yes | **no** | yes | yes | **lead** |
| `cors_misconfiguration` | h1_weakness Misconfiguration, owasp_wstg WSTG-CLNT-11 | yes | yes | **no** | yes | yes | **lead** |
| `exposed_file` | h1_weakness Information Disclosure, owasp_wstg WSTG-CONF-04 | yes | yes | **no** | yes | yes | **lead** |
| `open_redirect` | h1_weakness Open Redirect, owasp_wstg WSTG-CLNT-04 | yes | yes | **no** | yes | yes | **lead** |
| `authorization_two_account` | h1_weakness Insecure Direct Object Reference (IDOR), owasp_wstg WSTG-ATHZ-04, owasp_api API1:2023 Broken Object Level Authorization | yes | yes | **no** | yes | yes | **lead** |
| `missing_security_header` | h1_weakness Misconfiguration, owasp_wstg WSTG-CONF-07 | yes | yes | **no** | yes | yes | **lead** |
| `source_authorization_gap` | h1_weakness Insecure Direct Object Reference (IDOR), owasp_wstg WSTG-ATHZ-04 | yes | yes | **no** | yes | yes | **lead** |
| `cross_site_scripting` | cwe CWE-79, owasp_wstg WSTG-INPV-01 | yes | yes | **no** | yes | yes | **lead** |
| `sql_injection` | cwe CWE-89, owasp_wstg WSTG-INPV-05 | yes | yes | **no** | yes | yes | **lead** |
| `server_side_request_forgery` | cwe CWE-918, owasp_wstg WSTG-INPV-19 | yes | yes | **no** | yes | yes | **lead** |
| `graphql_introspection_exposed` | cwe CWE-200, owasp_wstg WSTG-APIT-01 | yes | yes | **no** | yes | yes | **lead** |

## What is missing, class by class

- **subdomain_takeover** - exploitation: claiming the name would register a service against someone else's infrastructure, which this pipeline does not do; the demonstration is the DNS answer and the fingerprint, and that is why a takeover finding is reported as a candidate with its evidence
- **cors_misconfiguration** - exploitation: requires a response that is not public: with credentials allowed and a body that changes per caller, the demonstration is a second origin reading a value only the first could set
- **exposed_file** - exploitation: a stored .env or .git directory is only a finding when what it exposes reaches a credential or a path an attacker can use; that has to be shown, not assumed
- **open_redirect** - exploitation: an open redirect alone is usually informative; it becomes a finding when it carries a token or lands on a login flow, and that chain has to be shown
- **authorization_two_account** - exploitation: demonstrated when the second account's session returns the owner's marker in a 200; a 403 or 404 is a clean negative for that object only
- **missing_security_header** - exploitation: absence of a header is not an exploit; it needs a concrete consequence (a clickjackable action, a downgrade path) shown on the page
- **source_authorization_gap** - exploitation: demonstrated when account B's session reads account A's object by ID and the response carries A's marker in a 200; a 403 or 404 is a clean negative for that object only

## Recorded limitations

- **source_authorization_gap** - the check is static: it cannot see authorization that lives in a concern, in a parent controller's before_action, or inside a policy scope, so every record it produces is a lead by construction and a count of hits is not a result
- **cross_site_scripting** - exploitation: the payload has to execute in a browser context the victim can be sent to; a reflected echo on its own is a lead, and self-XSS is not this class because the victim would be scripting their own session
- **sql_injection** - exploitation: a boolean or time difference that is stable across repeats and a query shown to change with it; an error message alone is information disclosure
- **server_side_request_forgery** - exploitation: the server reaching an address the caller cannot reach directly; a blind callback shows the fetch but not what came back
- **graphql_introspection_exposed** - exploitation: the schema alone is a lead, and it becomes this class only where it names a mutation or field that answers without a session

## The taxonomy mappings are unverified, on purpose

Every mapping carries `mapping_verified: false` and names the source it must be
checked against: owasp_wstg (OWASP Web Security Testing Guide), owasp_api (OWASP API Security Top 10 (2023)), h1_weakness (HackerOne weakness taxonomy). A mapping asserted from memory reads as fact and is
not one, which is the same error as a finding asserted from a match.

## Gaps worth naming

1. The Burp capability matrix (42 capabilities: 3 held, 17 partial, 22 absent) is
   a published File, not a file on disk, so it is not in this workspace. It is the
   map this library was meant to be built against; the rows that bear on a class
   are requested from the parent rather than reconstructed from memory.
2. Acceptance likelihood is per-program, not per-class: the same CORS record is
   informative at one program and accepted at another. `engine/program_intel.py`
   supplies the per-program half; the library holds the class half.

## The environment limit, stated once

Stage three of the source-review path - demonstrate an acceptable security impact -
**requires a target to demonstrate it on.** This environment has none:

- no Docker daemon and no `/var/run/docker.sock`; the `docker` binary is present but not executable
- `sudo` is blocked by the "no new privileges" flag, so nothing can be installed
- no PHP, no database server, no web server; only the `mysql` client and `sqlite3`
- 1.9 GB RAM, 1 CPU, 496 GB disk

Therefore **every code lead from the source-review path closes as
`SECURITY_IMPACT_UNPROVEN` until an instance exists somewhere we can reach.** The two
checks are real and proven - they fire on planted cases and read the codebase's own
idioms - and they stay exactly as they are, waiting for a target. A third pattern
against a tree nothing can be proven on would produce a third zero, which is why there
is no third pattern.

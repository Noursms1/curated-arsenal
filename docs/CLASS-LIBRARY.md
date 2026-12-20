# The class library

A finding is incomplete until six things exist: **class** (mapped to a published
taxonomy, never a name we made up), **detection** (the check that fires), **proof**
(the control plus the stored request and response, hashed), **exploitation** (what the
attacker gets, demonstrated rather than described), **remediation** (the specific fix),
and **acceptance** (whether the program pays for this class or closes it as
informative).

A record with the first three but not the fourth is a **lead**, and the record says
so. That is the state of every class in this first version: the detections exist and
are proven, and no exploitation path has been demonstrated yet.

## What each class has

| class | taxonomy | detection | proof | exploitation | remediation | acceptance | state |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `subdomain_takeover` | h1_weakness Subdomain Takeover, owasp_wstg WSTG-CONF-10 | yes | yes | **no** | yes | yes | **lead** |
| `cors_misconfiguration` | h1_weakness Misconfiguration, owasp_wstg WSTG-CLNT-11 | yes | yes | **no** | yes | yes | **lead** |
| `exposed_file` | h1_weakness Information Disclosure, owasp_wstg WSTG-CONF-04 | yes | yes | **no** | yes | yes | **lead** |
| `open_redirect` | h1_weakness Open Redirect, owasp_wstg WSTG-CLNT-04 | yes | yes | **no** | yes | yes | **lead** |
| `authorization_two_account` | h1_weakness Insecure Direct Object Reference (IDOR), owasp_wstg WSTG-ATHZ-04, owasp_api API1:2023 Broken Object Level Authorization | yes | yes | **no** | yes | yes | **lead** |
| `missing_security_header` | h1_weakness Misconfiguration, owasp_wstg WSTG-CONF-07 | yes | yes | **no** | yes | yes | **lead** |

## What is missing, class by class

- **subdomain_takeover** - exploitation: claiming the name would register a service against someone else's infrastructure, which this pipeline does not do; the demonstration is the DNS answer and the fingerprint, and that is why a takeover finding is reported as a candidate with its evidence
- **cors_misconfiguration** - exploitation: requires a response that is not public: with credentials allowed and a body that changes per caller, the demonstration is a second origin reading a value only the first could set
- **exposed_file** - exploitation: a stored .env or .git directory is only a finding when what it exposes reaches a credential or a path an attacker can use; that has to be shown, not assumed
- **open_redirect** - exploitation: an open redirect alone is usually informative; it becomes a finding when it carries a token or lands on a login flow, and that chain has to be shown
- **authorization_two_account** - exploitation: demonstrated when the second account's session returns the owner's marker in a 200; a 403 or 404 is a clean negative for that object only
- **missing_security_header** - exploitation: absence of a header is not an exploit; it needs a concrete consequence (a clickjackable action, a downgrade path) shown on the page

## The taxonomy mappings are unverified, on purpose

Every mapping carries `mapping_verified: false` and names the source it must be
checked against: owasp_wstg (OWASP Web Security Testing Guide), owasp_api (OWASP API Security Top 10 (2023)), h1_weakness (HackerOne weakness taxonomy). A mapping asserted from memory reads as fact and is
not one, which is the same error as a finding asserted from a match - so the library
states it has not been checked rather than implying it has.

## Two gaps worth naming

1. The Burp capability matrix is the map this was meant to be built from, and it is
   not in this workspace: no file matching burp, matrix or capability exists in
   `/downloads` or the repo. The library was built from the arsenal's own detections
   and the published taxonomy names instead, and the matrix should be folded in when
   it is available.
2. Acceptance likelihood is per-program, not per-class: the same CORS record is
   informative at one program and accepted at another. `engine/program_intel.py`
   supplies the per-program half; the library holds the class half.


"""The class library: a finding is incomplete until six things exist.

    1. Class          - mapped to a published taxonomy, never a name we made up
    2. Detection      - the check that fires
    3. Proof          - the control plus the stored request and response, hashed
    4. Exploitation   - what the attacker gets, demonstrated rather than described
    5. Remediation    - the specific fix for the owner
    6. Acceptance     - whether the program pays for this class or closes it as informative

A record with 1-3 but not 4 is a lead and says so. Remediation is not generosity:
programs accept faster and a report carrying the fix reads as competence.

Taxonomy names are recorded with the source they are to be checked against, because
a mapping asserted from memory is the same class of error as a finding asserted from
a match: it reads as fact and is not one.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

ELEMENTS = ("class", "detection", "proof", "exploitation", "remediation", "acceptance")

# Every mapping names its source and is marked unverified until it is checked
# against that source's own index.
TAXONOMY_SOURCES = {
    "owasp_wstg": "OWASP Web Security Testing Guide",
    "owasp_api": "OWASP API Security Top 10 (2023)",
    "h1_weakness": "HackerOne weakness taxonomy",
    "cwe": "MITRE Common Weakness Enumeration",
}

CLASSES: List[Dict[str, Any]] = [
    {
        "id": "subdomain_takeover",
        "name": "Subdomain takeover",
        "taxonomy": {"h1_weakness": "Subdomain Takeover", "owasp_wstg": "WSTG-CONF-10"},
        "mapping_verified": False,
        "detection": {"module": "engine.takeover", "proof": "tests/test_takeover.py"},
        "proof_requirements": "the CNAME answer, the target's resolution state, and the page fingerprint, each stored with a sha256",
        "exploitation": None,
        "exploitation_note": "claiming the name would register a service against someone else's infrastructure, which this pipeline does not do; the demonstration is the DNS answer and the fingerprint, and that is why a takeover finding is reported as a candidate with its evidence",
        "remediation": "remove the dangling CNAME, or re-create the resource it points at, then confirm the name resolves to something the owner controls",
        "acceptance_note": "accepted by programs that list wildcard assets and name takeover; closed as informative where the record is a CNAME into live infrastructure",
    },
    {
        "id": "cors_misconfiguration",
        "name": "CORS misconfiguration",
        "taxonomy": {"h1_weakness": "Misconfiguration", "owasp_wstg": "WSTG-CLNT-11"},
        "mapping_verified": False,
        "detection": {"module": "engine.exposure", "proof": "tests/test_exposure.py"},
        "proof_requirements": "the reflected Origin, the credentials header, and the body compared with and without an Origin, hashed",
        "exploitation": None,
        "exploitation_note": "requires a response that is not public: with credentials allowed and a body that changes per caller, the demonstration is a second origin reading a value only the first could set",
        "remediation": "allow-list the exact origins that need the response, send Vary: Origin, and never combine a reflected origin with Access-Control-Allow-Credentials",
        "acceptance_note": "closed as informative at most programs when the body is public - the platform's own focus sections are what decide this, not the header alone",
    },
    {
        "id": "exposed_file",
        "name": "Exposed version-control or environment file",
        "taxonomy": {"h1_weakness": "Information Disclosure", "owasp_wstg": "WSTG-CONF-04"},
        "mapping_verified": False,
        "detection": {"module": "engine.exposure", "proof": "tests/test_exposure.py"},
        "proof_requirements": "the status, the marker that only the real file produces, and the body with its sha256",
        "exploitation": None,
        "exploitation_note": "a stored .env or .git directory is only a finding when what it exposes reaches a credential or a path an attacker can use; that has to be shown, not assumed",
        "remediation": "stop serving the path at the edge, rotate anything the file exposed, and add the path to the deployment's ignore rules",
        "acceptance_note": "accepted when the file yields a usable secret or source; informative when it yields nothing an attacker could act on",
    },
    {
        "id": "open_redirect",
        "name": "Open redirect",
        "taxonomy": {"h1_weakness": "Open Redirect", "owasp_wstg": "WSTG-CLNT-04"},
        "mapping_verified": False,
        "detection": {"module": "engine.redirects", "proof": "tests/test_redirects.py"},
        "proof_requirements": "the request with the parameter we chose, the status, and the Location header naming the probe host",
        "exploitation": None,
        "exploitation_note": "an open redirect alone is usually informative; it becomes a finding when it carries a token or lands on a login flow, and that chain has to be shown",
        "remediation": "allow-list destination hosts, or map destinations to server-side ids instead of accepting a URL",
        "acceptance_note": "informative at many programs unless chained; the program's own exclusions decide",
    },
    {
        "id": "authorization_two_account",
        "name": "Horizontal authorization failure (two accounts)",
        "taxonomy": {"h1_weakness": "Insecure Direct Object Reference (IDOR)", "owasp_wstg": "WSTG-ATHZ-04", "owasp_api": "API1:2023 Broken Object Level Authorization"},
        "mapping_verified": False,
        "detection": {"module": "engine.authorization", "proof": "tests/test_authorization.py"},
        "proof_requirements": "three stored request/response pairs (owner, second account, anonymous) with hashes, and a marker only the owner could set",
        "exploitation": None,
        "exploitation_note": "demonstrated when the second account's session returns the owner's marker in a 200; a 403 or 404 is a clean negative for that object only",
        "remediation": "authorize every object access against the session's subject, not against the id supplied; add a test that asserts a foreign id returns 404",
        "acceptance_note": "the class programs name most often as a focus and as Critical; Credit Karma and Airbnb both do",
    },
    {
        "id": "missing_security_header",
        "name": "Missing security header",
        "taxonomy": {"h1_weakness": "Misconfiguration", "owasp_wstg": "WSTG-CONF-07"},
        "mapping_verified": False,
        "detection": {"module": "engine.exposure", "proof": "tests/test_exposure.py"},
        "proof_requirements": "the response headers as received, hashed",
        "exploitation": None,
        "exploitation_note": "absence of a header is not an exploit; it needs a concrete consequence (a clickjackable action, a downgrade path) shown on the page",
        "remediation": "send the header at the edge for the whole host, not per route",
        "acceptance_note": "informative at nearly every program, which is why it is recorded as informational and never as a finding",
    },
    {
        "id": "hardcoded_secret",
        "name": "Hard-coded credential in an application package",
        "taxonomy": {"cwe": "CWE-798: Use of Hard-coded Credentials",
                     "h1_weakness": "Use of Hard-coded Credentials"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/apk_surface.py",
                      "proof": "tests/test_apk_surface.py"},
        "proof_requirements": "the package's sha256, the member the literal sits in with its own sha256, and a raw byte search of that member that finds it without the DEX parser",
        "exploitation": None,
        "exploitation_note": "a compiled-in key is a lead until it is shown to reach something: a credential that signs requests as a live account, or a token that reads data the app's own users cannot. Nothing in the package proves that, and the report says so",
        "remediation": "rotate the credential, fetch it at run time from the server or the keystore, and remove it from the build that ships",
        "acceptance_note": "accepted when the literal is a live credential for a service in the program's own estate; closed as informative when it is a public SDK key the vendor documents, or a dead value in an old build",
    },
    {
        "id": "android_exposed_component",
        "name": "Exported Android component reachable by other apps",
        "taxonomy": {"cwe": "CWE-926: Improper Export of Android Application Components",
                     "h1_weakness": "Misconfiguration"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/android_manifest_audit.py",
                      "proof": "tests/test_apk_surface.py"},
        "proof_requirements": "the manifest entry, the exported attribute as declared, and the package's sha256",
        "exploitation": None,
        "exploitation_note": "an exported component is reachable, not exploited: it becomes a finding when a second app starts it and receives data or an action the caller should not have. That needs a device or an emulator, and the static report records the component as a lead",
        "remediation": "set android:exported=\"false\" on every component that does not have to answer other apps, and guard the ones that do with a signature-level permission",
        "acceptance_note": "accepted when the component returns data or performs a privileged action for an unprivileged caller; closed as informative when it only opens the app's own launcher screen",
    },
    {
        "id": "android_insecure_build",
        "name": "Android build configured for debugging or cleartext",
        "taxonomy": {"cwe": "CWE-489: Active Debug Code", "h1_weakness": "Misconfiguration"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/android_manifest_audit.py",
                      "proof": "tests/test_apk_surface.py"},
        "proof_requirements": "the manifest attribute as declared, and the package's sha256",
        "exploitation": None,
        "exploitation_note": "a debuggable or cleartext build is a condition, not an exploit: what it yields depends on what the app stores and what it sends, and neither is shown by the manifest",
        "remediation": "build release packages with android:debuggable=\"false\", android:allowBackup=\"false\" and a network security config that refuses cleartext",
        "acceptance_note": "rarely paid on its own; recorded so a reviewer knows what the build allows before reading anything else in the package",
    },
    {
        "id": "android_dangerous_permission",
        "name": "Android package requests a permission that reaches the person",
        "taxonomy": {"cwe": "CWE-250: Execution with Unnecessary Privileges",
                     "h1_weakness": "Privacy Violation"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/android_manifest_audit.py",
                      "proof": "tests/test_apk_surface.py"},
        "proof_requirements": "the permission as declared in the manifest, and the package's sha256",
        "exploitation": None,
        "exploitation_note": "a declared permission is a capability the app asked for, not a misuse of it: it is recorded so a reviewer can ask why it is there, and it is never a finding by itself",
        "remediation": "remove the permission the feature does not need, or move the capability to a component that asks for it at the moment it is used",
        "acceptance_note": "informative at most programs, and several list Android permissions as ineligible outright, which is what the class is declared for: it can be suppressed without suppressing the rest of the package's report",
    },
    {
        "id": "cross_site_scripting",
        "name": "Cross-site scripting",
        "taxonomy": {"cwe": "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
                     "owasp_wstg": "WSTG-INPV-01"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/xss_reflected.py",
                      "proof": "tests/test_xss.py"},
        "proof_requirements": "the request carrying the payload, the response that returns it unencoded, and the stored response with its sha256; for the stored variant, the second read that comes back from the application's own storage",
        "exploitation": None,
        "exploitation_note": "demonstrated when the payload executes in a browser context the victim can be sent to; a reflected echo on its own is a lead, and self-XSS is not this class because the victim would be scripting their own session",
        "remediation": "encode output for the context it lands in, and refuse markup that reaches an HTML sink",
        "acceptance_note": "accepted where the payload executes without an unlikely amount of victim interaction; several programs exclude self-XSS and high-interaction variants only, which is narrower than this class",
    },
    {
        "id": "sql_injection",
        "name": "SQL injection",
        "taxonomy": {"cwe": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
                     "owasp_wstg": "WSTG-INPV-05"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/sql_injection_error_based_time_based_boo.py",
                      "proof": "tests/test_sql_injection.py"},
        "proof_requirements": "the parameter, the error or timing difference measured against a noise baseline over repeated requests, and the stored responses with their sha256",
        "exploitation": None,
        "exploitation_note": "demonstrated when a boolean or time difference is stable across repeats and the query is shown to change with it; an error message alone is information disclosure, not this class",
        "remediation": "parameterise every query and stop concatenating input into SQL",
        "acceptance_note": "accepted on a reproducible data read; informative where the difference sits inside the noise baseline",
    },
    {
        "id": "server_side_request_forgery",
        "name": "Server-side request forgery",
        "taxonomy": {"cwe": "CWE-918: Server-Side Request Forgery (SSRF)",
                     "owasp_wstg": "WSTG-INPV-19"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/ssrf_fetch_probe.py",
                      "proof": "tests/test_ssrf.py"},
        "proof_requirements": "the parameter, the request the server made to an address it was not given, and the stored response or the callback that proves the fetch happened",
        "exploitation": None,
        "exploitation_note": "demonstrated when the server reaches an address the caller cannot reach directly; a blind callback alone shows the fetch but not what came back",
        "remediation": "allow-list destination hosts, and block link-local and cloud metadata ranges at the resolver",
        "acceptance_note": "accepted where internal data comes back; informative where only a blind callback is shown",
    },
    {
        "id": "graphql_introspection_exposed",
        "name": "GraphQL introspection exposed",
        "taxonomy": {"cwe": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                     "owasp_wstg": "WSTG-APIT-01"},
        "mapping_verified": False,
        "detection": {"module": "data/scripts/gql_assessor.py",
                      "proof": "tests/test_gql_assessor.py"},
        "proof_requirements": "the introspection query, the schema returned, and the stored response with its sha256",
        "exploitation": None,
        "exploitation_note": "the schema is a lead: it becomes this class only where it names a mutation or a field that answers without a session, and that has to be shown rather than inferred from the schema's size",
        "remediation": "disable introspection in production, or restrict it to an authenticated role",
        "acceptance_note": "closed as informative at most programs unless the schema exposes an unauthorised path",
    },
]


def by_id(class_id: str) -> Optional[Dict[str, Any]]:
    for entry in CLASSES:
        if entry["id"] == class_id:
            return entry
    return None


def completeness(entry: Dict[str, Any], *, acceptance: Optional[str] = None) -> Dict[str, Any]:
    """Which of the six exist, and what that makes the record."""
    have: Dict[str, bool] = {
        "class": bool(entry.get("taxonomy")),
        "detection": bool((entry.get("detection") or {}).get("module")),
        "proof": bool(entry.get("proof_requirements")),
        "exploitation": bool(entry.get("exploitation")),
        "remediation": bool(entry.get("remediation")),
        "acceptance": bool(acceptance or entry.get("acceptance_note")),
    }
    missing = [name for name in ELEMENTS if not have[name]]
    if not have["exploitation"]:
        state = "lead"
        reason = "the path to what an attacker gets is not demonstrated, so this is a lead, not a finding"
    elif missing:
        state = "incomplete"
        reason = "missing: %s" % ", ".join(missing)
    else:
        state = "finding"
        reason = "all six elements are present"
    return {"have": have, "missing": missing, "state": state, "reason": reason}


def library_view(records: Optional[Iterable[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """The library as a table: each class and what it still lacks."""
    view = []
    for entry in (records or CLASSES):
        check = completeness(entry)
        view.append({
            "id": entry["id"],
            "taxonomy": entry.get("taxonomy"),
            "mapping_verified": bool(entry.get("mapping_verified")),
            "detection": (entry.get("detection") or {}).get("module"),
            "has": check["have"],
            "missing": check["missing"],
            "state": check["state"],
        })
    return view

CLASSES.append({
    "id": "source_authorization_gap",
    "name": "Nested-resource authorization gap (source review)",
    "taxonomy": {"h1_weakness": "Insecure Direct Object Reference (IDOR)", "owasp_wstg": "WSTG-ATHZ-04"},
    "mapping_verified": False,
    "detection": {"module": "engine.source_review", "proof": "tests/test_source_review.py"},
    "proof_requirements": "the dangerous line with its file and line, the route that reaches the action, and a second account's session returning the first account's object",
    "exploitation": None,
    "exploitation_note": "demonstrated when account B's session reads account A's object by ID and the response carries A's marker in a 200; a 403 or 404 is a clean negative for that object only",
    "remediation": "resolve the child through the parent association, or load it and then authorize the loaded object",
    "acceptance_note": "accepted where the policy names IDOR or object-level authorization; the reachability argument is what separates it from a style complaint",
    "known_limitations": "the check is static: it cannot see authorization that lives in a concern, in a parent controller's before_action, or inside a policy scope, so every record it produces is a lead by construction and a count of hits is not a result",
})

CLASSES.append({
    "id": "policy_rule_gap",
    "name": "Policy rule enabling a read on a subject property alone",
    "taxonomy": {"h1_weakness": "Insecure Direct Object Reference (IDOR)", "owasp_wstg": "WSTG-ATHZ-04"},
    "mapping_verified": False,
    "detection": {"module": "engine.policy_review", "proof": "tests/test_policy_review.py"},
    "proof_requirements": "the rule and the ability, the controller that asks for the ability, and a second account's session reading the object the rule opened",
    "exploitation": None,
    "exploitation_note": "demonstrated when account B's session reads the object through the ability this rule enables, with A's marker in the response",
    "remediation": "gate the rule on the parent ability (`can?(:read_project)`) or on the membership condition the parent action already required",
    "acceptance_note": "accepted where the object is not public by design; the reachability argument is what separates it from a policy that intentionally opens a public read",
    "known_limitations": "a rule with no gate is often correct - public reads are enabled for everyone on purpose - so this pattern cannot tell deliberate from accidental, and its records are leads by construction",
})

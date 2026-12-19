# cors_misconfig_probe

Asks whether a response hands an arbitrary origin access it should not have.

**The doubt it settles:** a response can be read cross-origin by any site the
server chooses to trust, and nothing in the catalogue answered that with
evidence a reviewer can check. A wildcard alone is not a vulnerability; a server
that echoes back whatever `Origin` it is sent, together with
`Access-Control-Allow-Credentials: true`, is.

**How it answers:** two GETs per URL - one with no `Origin` (the baseline) and one
with `Origin: https://arsenal-probe.example`, a site that has no business being
trusted. A finding needs the probe response to reflect that origin, firm when
credentials are allowed and tentative when they are not. Both exchanges are kept
as the proof pair, header blocks included.

**Cost:** two requests per URL, declared before the first one; the tool refuses
to run when the URL set would cost more than `--max-requests`.

**Control:** `engine/controls.py` serves `/cors-echo`, which reflects whatever
origin it is sent and allows credentials, and `/cors-safe`, which allows only its
own origin. The tool fires on the first and stays silent on the second.

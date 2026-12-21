# -*- coding: utf-8 -*-
"""Certificate verification for the tools that speak TLS.

Verification is on. A tool that needs to reach a target whose certificate is
self-signed or otherwise untrusted has to be told so by the operator, with
`--allow-insecure-tls` (or `-k`); no tool decides that for itself. That is the
difference between a capability and a defect: probing a staging host behind a
throwaway certificate is a real job, and a scanner that quietly stops checking
can be answered by anything on the path, so its "no findings" means nothing.

When the flag is given the report says so - see `diagnostic()` - because a run
that could not tell the target from a man in the middle is not a clean run, and
a reader has to be able to see that in the output rather than infer it from the
code.

Tools that read positions out of `sys.argv` call `consume()` first, so the flag
never lands in a positional argument.

This module is the one place in the catalogue where an unverified context is
built. `tests/test_admission.py` refuses that call everywhere else.
"""
from __future__ import annotations

import ssl
import sys

FLAG = "--allow-insecure-tls"
SHORT_FLAG = "-k"

_ANSWER = {"given": None}


def allow_insecure():
    """True only when the operator asked for it on the command line."""
    if _ANSWER["given"] is None:
        arguments = sys.argv[1:]
        _ANSWER["given"] = FLAG in arguments or SHORT_FLAG in arguments
    return _ANSWER["given"]


def verify():
    """The value for requests' `verify=` argument."""
    return not allow_insecure()


def context():
    """A client SSL context: verified by default, unverified only when told."""
    ctx = ssl.create_default_context()
    if allow_insecure():
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def consume():
    """Take the flag out of sys.argv so a tool that reads positions is unaffected."""
    if allow_insecure():
        sys.argv[:] = [arg for arg in sys.argv if arg not in (FLAG, SHORT_FLAG)]


def diagnostic():
    """One diagnostics entry for a report, or None when verification was on."""
    if not allow_insecure():
        return None
    return {
        "check": "tls_verification",
        "message": "TLS verification was off (%s): the target's certificate was "
                   "not checked, so the host may not be the host it claims." % FLAG,
    }


def apply(ctx):
    """Verify by default on a context a tool built for itself, or stop when told.

    The tools that probe a TLS handshake build their own context to pin a
    protocol version; this keeps that context verified unless the operator asked
    otherwise, and loads the default trust store when it does verify.
    """
    if allow_insecure():
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.load_default_certs()
    return ctx

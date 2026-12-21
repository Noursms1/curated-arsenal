"""Throttle every outbound HTTP request in a tool subprocess, when the runner asks for it.

Two programs in the rotation publish a rate limit the loop has to honour - portswigger asks
for one request per second, files for two - and the tools cannot be relied on to pace
themselves: several make their own burst inside one invocation. A rate limit that lives in
each tool is a rate limit that is wrong in some tool.

So it lives at the transport instead. Python imports `sitecustomize` at interpreter start if
it is on the path, which the runner arranges; the wrapper then spaces every `requests` call
by `ARSENAL_MIN_REQUEST_INTERVAL` seconds. With the variable unset nothing is patched and no
behaviour changes, so this file is inert for every run that did not ask for a rate.
"""

import os
import time

_interval = float(os.environ.get("ARSENAL_MIN_REQUEST_INTERVAL") or 0)

if _interval > 0:  # pragma: no branch - the whole file is a no-op without the variable
    try:
        import requests
    except Exception:  # pragma: no cover - a tool that does not use requests needs nothing
        requests = None

    if requests is not None:
        _last = [0.0]

        def _paced(call):
            def wrapper(*args, **kwargs):
                waited = time.monotonic() - _last[0]
                remaining = _interval - waited
                if remaining > 0:
                    time.sleep(remaining)
                try:
                    return call(*args, **kwargs)
                finally:
                    _last[0] = time.monotonic()
            wrapper.__name__ = getattr(call, "__name__", "request")
            return wrapper

        requests.sessions.Session.request = _paced(requests.sessions.Session.request)
        # `requests.get` goes through the module-level function, which builds its own
        # session: both paths are paced, and a tool that uses either is covered.
        requests.api.request = _paced(requests.api.request)

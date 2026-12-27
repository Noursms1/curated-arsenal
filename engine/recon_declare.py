"""The chain's own fetches go through a declaration, one host at a time.

The child runs under the guard (engine.net_guard), and the guard refuses a host
the run was never told it may use. This is how a host is told: before each
request the chain makes on its own account, the host is declared on the pipe
(engine.duplex), the parent answers against the program's scope
(engine.recon_authority), and only an allowed answer reaches the network.

Two properties worth naming:

- **Every request the chain makes itself is declared**, including the follow of
  a redirect that lands on another host: that landing is a host the chain
  discovered at fetch time, and it is declared before the second request rather
  than followed because the first one said so.
- **A refusal is an answer, not an exception.** A host the program does not
  cover produces an `Answer` in the shape every source already reports
  (`could_not_ask`, with the refusal's own sentence in `detail`), so the step
  that asked says what happened and the chain carries on with the hosts it may
  use.

The guard's list is the set of hosts this run has been told it may use: it
starts at the run's own target and grows only with an allowed declaration. It is
kept in one place, under a lock, because the endpoint step reads bundles from a
small pool of threads and a list that two threads replace is a list that loses a
host the other one is about to use.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

from . import net_guard
from .recon import host_of
from .sources import http, states

REDIRECT_STATUSES = (301, 302, 303, 307, 308)

# How many refusals one page of the report carries. A refusal is one line, and a
# chain that discovered hundreds of hosts should not need every one of them in a
# single document to be readable - but nothing is dropped on the way out: the
# rest are on the next page and `refusals_total` says how many there are.
DEFAULT_REFUSAL_PAGE = 50


def host_in(url: str) -> str:
    """The host a URL would connect to, or "" when it has none."""
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def refused_answer(url: str, decision: Dict[str, Any]) -> http.Answer:
    """A refused declaration as the answer shape every source already reports."""
    sentence = str(decision.get("sentence") or "").strip() or (
        "the declaration for %r was refused, so no request was made" % host_in(url))
    return http.Answer(
        url=url,
        state=states.COULD_NOT_ASK,
        detail=sentence,
        error="declaration_refused",
    )


class DeclaringFetch:
    """`http.fetch`, with the host declared and allowed before the request.

    Callable with the same keyword arguments as `http.fetch`, so it can stand in
    for it at every fetch site the chain owns. `allow_redirects` is the one
    argument it handles itself: the follow is a second request, so it is a second
    declaration, and it is done here rather than inside `requests`, where the
    guard would see it and the declaration never would.
    """

    def __init__(self, declarer: Any, fetch: Any = None, guard: Any = None):
        self.declarer = declarer
        self.fetch = fetch or http.fetch
        self.guard = guard or net_guard
        self.allowed_hosts: List[str] = []
        self.refusals: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- the fetch
    def __call__(self, url: str, **kwargs: Any) -> http.Answer:
        follow = bool(kwargs.pop("allow_redirects", True))
        answer = self.ask_then_fetch(url, **kwargs)
        if not follow or answer.status not in REDIRECT_STATUSES:
            return answer
        landing = self._landing(url, answer)
        if not landing:
            return answer
        if host_in(landing) == host_in(url):
            # The same host, so the same decision stands for the follow; the
            # request itself is still declared, because it is a second request.
            return self.ask_then_fetch(landing, seed="redirect on %s" % host_in(url), **kwargs)
        decision = self.declarer.declare(host_in(landing), "redirect from %s" % host_in(url))
        if not decision.get("allowed"):
            self._note(host_in(landing), "redirect from %s" % host_in(url), decision)
            answer.detail = "; ".join(
                part for part in (
                    answer.detail,
                    "not followed: %s" % (decision.get("sentence") or "the redirect host "
                                          "was not declared"),
                ) if part
            )
            return answer
        # The declaration just made is the decision for this request, so the
        # request goes out on it rather than asking the same question twice.
        if not self._remember(host_in(landing)):
            return refused_answer(landing, decision)
        return self._fetch_now(landing, **kwargs)

    def ask_then_fetch(self, url: str, *, seed: str = "", **kwargs: Any) -> http.Answer:
        """Declare the host of this URL, and fetch only if the answer allows it."""
        host = host_in(url)
        decision = self.declarer.declare(host, seed)
        if not decision.get("allowed"):
            self._note(host, seed, decision)
            return refused_answer(url, decision)
        if not self._remember(host):
            return http.Answer(
                url=url,
                state=states.COULD_NOT_ASK,
                detail=(
                    "%s is not inside the scope this run was installed with, so the guard "
                    "refused it and no request was made" % host),
                error="guard_refused_the_declared_host",
            )
        return self._fetch_now(url, **kwargs)

    def _fetch_now(self, url: str, **kwargs: Any) -> http.Answer:
        """The request itself, on a declaration that has already been answered.

        The guard keeps one list for the process, and the fetch may be one of
        several in flight: it is not cleared here, because clearing it would
        refuse a request another thread has just been allowed to make. It grows
        with each allowed declaration and never shrinks during the run.
        """
        return self.fetch(url, allow_redirects=False, **kwargs)

    # ------------------------------------------------------------------- state
    def _remember(self, host: str) -> bool:
        """Put an allowed host in the guard's list, keeping the list monotone."""
        if not host:
            return False
        with self._lock:
            if host in self.allowed_hosts:
                return True
            wanted = self.allowed_hosts + [host]
            try:
                # Clearing first is the guard's own rule: a scope is replaced by
                # a decision, never widened as a side effect.
                self.guard.clear_scope()
                self.guard.set_scope(wanted)
            except net_guard.ScopeWidened:
                return False
            except Exception:  # noqa: BLE001 - a guard that cannot be set refuses
                return False
            self.allowed_hosts = wanted
            return True

    def _note(self, host: str, seed: str, decision: Dict[str, Any]) -> None:
        self.refusals.append({
            "host": host,
            "seed": seed,
            "party": decision.get("party"),
            "reason": decision.get("reason"),
            "sentence": decision.get("sentence"),
        })

    @staticmethod
    def _landing(url: str, answer: http.Answer) -> str:
        """Where a 3xx points, resolved against the URL that produced it."""
        location = ""
        for key, value in (answer.headers or {}).items():
            if str(key).lower() == "location":
                location = str(value)
                break
        if not location:
            return ""
        try:
            return urljoin(url, location)
        except ValueError:
            return ""

    def ledger(self, page_size: int = DEFAULT_REFUSAL_PAGE,
               cursor: Any = None) -> Dict[str, Any]:
        """What this run was told it may use, and what it was refused.

        The refusals are a page, not a cut: `refusals_total` is how many the run
        collected, `next_cursor` is where the next page starts, and
        `refusals_page` reads it. The whole set is also kept in the asset ledger
        (`engine.asset_ledger`), which is where a later run finds it.
        """
        return {
            "allowed_hosts": list(self.allowed_hosts),
            "refused": self.refusals_page(page_size=page_size, cursor=cursor)["refused"],
            "refusals_total": len(self.refusals),
            "refusals_kept": len(self.refusals),
            "page_size": int(page_size),
            "next_cursor": (str(int(cursor or 0) + int(page_size))
                            if int(cursor or 0) + int(page_size) < len(self.refusals)
                            else None),
        }

    def refusals_page(self, page_size: int = DEFAULT_REFUSAL_PAGE,
                      cursor: Any = None) -> Dict[str, Any]:
        """One page of this run's refusals, from `cursor` onwards."""
        try:
            start = max(0, int(str(cursor or 0)))
        except (TypeError, ValueError):
            start = 0
        width = max(1, int(page_size or DEFAULT_REFUSAL_PAGE))
        window = [dict(item) for item in self.refusals[start:start + width]]
        following = start + len(window)
        return {
            "refused": window,
            "total": len(self.refusals),
            "cursor": str(start),
            "next_cursor": str(following) if following < len(self.refusals) else None,
        }

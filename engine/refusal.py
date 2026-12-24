"""Which party refused, carried by the refusal itself.

A run refuses for reasons that belong to different parties, and a reader of the
refusal needs to know which one spoke:

- `program_scope` - the program's published or stored scope does not cover the
  target. The party that refused is the program.
- `app_guard` - this application's own guard refused a request it could not
  authorise. The party that refused is the application.
- `authorised_targets` - the run's own target list, the hosts this particular run
  was authorised for, does not include the target. The party is the run.

They are three names rather than one on purpose. "Refused" tells a reader
nothing about what to change: a program's scope is a fact about the program, the
guard is a fact about this deployment, and the run's target list is a fact about
the request in hand. Collapsing them into a single word is how a refusal ends up
being read as the wrong party's decision.

A refusal cannot be constructed without one. That is the point: the party is
supplied by the code that refuses, at the site that knows which party it is,
rather than inferred later from the words of the sentence.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

PROGRAM_SCOPE = "program_scope"
APP_GUARD = "app_guard"
AUTHORISED_TARGETS = "authorised_targets"

PARTIES = (PROGRAM_SCOPE, APP_GUARD, AUTHORISED_TARGETS)

PARTY_LABELS = {
    PROGRAM_SCOPE: "the program's scope",
    APP_GUARD: "this application's guard",
    AUTHORISED_TARGETS: "this run's authorised targets",
}


class Refusal(Exception):
    """A refusal that names the party that refused.

    `party` is required and has no default: a refusal whose party is unknown is
    not constructible, because the whole point of the type is that the raiser
    knows and the reader is told.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        party: str,
        detail: Optional[Dict[str, Any]] = None,
        http_status: Optional[int] = None,
    ):
        if party not in PARTIES:
            raise ValueError(
                "a refusal's party must be one of %s, not %r: the three parties are "
                "distinct on purpose" % (", ".join(PARTIES), party)
            )
        super().__init__(message)
        self.code = code
        self.message = message
        self.party = party
        self.detail = dict(detail or {})
        self.http_status = http_status

    @property
    def party_label(self) -> str:
        return PARTY_LABELS[self.party]

    def as_dict(self) -> Dict[str, Any]:
        payload = {
            "code": self.code,
            "message": self.message,
            "party": self.party,
            "party_label": self.party_label,
        }
        if self.http_status is not None:
            payload["http_status"] = self.http_status
        if self.detail:
            payload["detail"] = dict(self.detail)
        return payload

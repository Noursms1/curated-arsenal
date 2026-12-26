"""Every `/api/admin` rule refuses a caller that carries no admin header.

The claim that all of them carry `@admin_route()` was a hand count, and a count is
not a guard: a new admin route added without the decorator changes the number and
nothing in the suite fails. Listing the rules and reading a marker off each view
would not fix that either, because a route can carry the marker and still reach the
view - the marker is an attribute, and the request path is what matters.

So this drives the request each rule describes, with no admin header, and asserts
the refusal the decorator itself produces:

* 401 `admin_secret_wrong` when a secret is configured, which is the decorator
  answering before the view is called;
* 503 `admin_secret_missing` when it is not, which is the whole admin surface
  answering "not configured" rather than running anything.

A route that forgets the decorator is named by its rule and its view, so the
failure says which one to fix instead of reporting a number. The exact code and
reason are asserted, not just a 4xx: the decorator also answers 429 once ten wrong
attempts have been made from one address, and a test that accepted any refusal
would pass on that alone.

The requests carry no body and a placeholder for every path parameter, which is
enough: the decorator answers before the view reads either. A route that is
missing the decorator therefore fails here rather than mutating something - and if
it did run, `clean_env` has already pointed the state document and the work
directory at this test's own temporary paths.
"""

import re

_PARAMETER = re.compile(r"<(?:(?P<converter>[a-zA-Z_]+):)?(?P<name>[a-zA-Z_]+)>")

#: A path parameter's placeholder, by the converter its rule declares. A converter
#: this does not know gets the plain string, which the router will refuse with a
#: 404 rather than a 500 - and a 404 is a failure here too, because it means the
#: rule did not answer with the decorator's refusal.
_PLACEHOLDERS = {
    "int": "1",
    "float": "1.5",
    "path": "placeholder/path",
    "uuid": "00000000-0000-0000-0000-000000000000",
}
_DEFAULT_PLACEHOLDER = "placeholder"


def _admin_rules():
    """(rule, method) for every method of every rule under /api/admin."""
    from app import app

    pairs = []
    for rule in app.url_map.iter_rules():
        if not str(rule.rule).startswith("/api/admin"):
            continue
        for method in sorted(rule.methods or ()):
            if method in ("HEAD", "OPTIONS"):
                continue
            pairs.append((rule, method))
    return pairs


def _path_for(rule):
    """The rule's own path with each parameter filled by its converter's placeholder."""

    def replace(match):
        converter = match.group("converter") or "string"
        return _PLACEHOLDERS.get(converter, _DEFAULT_PLACEHOLDER)

    return _PARAMETER.sub(replace, rule.rule)


def _ask_every_rule(client, rules):
    """One request per rule, with no admin header and no body.

    The attempt limiter is reset before each rule, because it allows ten wrong
    attempts a minute from one address and this walk makes one per rule: without
    the reset the eleventh rule onwards answers 429, which is the decorator's own
    rate limit rather than its refusal, and the test would be measuring the burst
    instead of the guard. Each rule is asked once, from a clean counter.
    """
    from engine import security

    answers = []
    for rule, method in rules:
        security.LIMITER.reset()
        path = _path_for(rule)
        response = client.open(path, method=method)
        body = response.get_json(silent=True) or {}
        error = body.get("error") if isinstance(body, dict) else None
        error = error if isinstance(error, dict) else {}
        detail = error.get("detail") if isinstance(error.get("detail"), dict) else {}
        answers.append({
            "rule": rule,
            "method": method,
            "path": path,
            "status": response.status_code,
            "code": error.get("code"),
            "reason": detail.get("reason"),
        })
    return answers


def _wrong_answers(answers, status, code, reason):
    """The answers that are not the refusal this test expects, named by rule and view."""
    wrong = []
    for answer in answers:
        if (answer["status"], answer["code"], answer["reason"]) == (status, code, reason):
            continue
        rule = answer["rule"]
        wrong.append("%s %s (%s -> %s): answered %s %r/%r, not %s %r/%r"
                     % (answer["method"], answer["path"], rule.rule, rule.endpoint,
                        answer["status"], answer["code"], answer["reason"],
                        status, code, reason))
    return wrong


def _assert_all_refused(answers, status, code, reason):
    wrong = _wrong_answers(answers, status, code, reason)
    assert not wrong, (
        "these /api/admin rules did not answer with the admin decorator's refusal, so "
        "the request reached the view:\n  " + "\n  ".join(wrong))


def test_every_admin_rule_refuses_a_caller_without_the_admin_header(admin_secret):
    """A configured secret, and no header: every rule answers 401 and runs nothing."""
    from app import app

    rules = _admin_rules()
    assert rules, ("no rule under /api/admin was found, so this test would pass by "
                   "finding nothing: the walk over app.url_map is wrong, not the app")

    answers = _ask_every_rule(app.test_client(), rules)

    _assert_all_refused(answers, 401, "unauthorized", "admin_secret_wrong")


def test_every_admin_rule_refuses_when_the_secret_is_unset():
    """No configured secret: every rule answers 503 and issues nothing."""
    from app import app

    rules = _admin_rules()
    assert rules, ("no rule under /api/admin was found, so this test would pass by "
                   "finding nothing: the walk over app.url_map is wrong, not the app")

    answers = _ask_every_rule(app.test_client(), rules)

    _assert_all_refused(answers, 503, "not_configured", "admin_secret_missing")

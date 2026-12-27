# ADR-0003: A missing access-notification destination refuses the send

- Status: Accepted
- Date: 2026-12-27
- Decided by: Nour Omar, 2026-12-27
- Scope: `engine/access_notifications.py`, the admin route that reports the setting, the page that describes it, and their tests
- Related: [PILOT.md](PILOT.md), [API.md](API.md), [ENGINE-ANSWER-GATE.md](ENGINE-ANSWER-GATE.md)

This record decides what the access-notification path does when no destination address is configured, and that the repository supplies no address of its own. The decision is the owner's: it is about where a client's request may be mailed, which is not the engine's to make.

## Goal

An access request is stored whether or not anyone is told about it. This record is about the telling: when a new request arrives, the deployment announces it to one address, and this record fixes what happens when that address is missing.

## Context

`engine/access_notifications.py` reads the destination from a deployment variable, `ARSENAL_ACCESS_NOTIFY_EMAIL`, or from an address saved on the `/admin` page. A variable wins over a saved address, the way the pilot path resolves its chat id.

Until this decision the module also carried a default destination, the owner's own inbox, used when neither source was set. A default made a fresh deployment announce somewhere nobody had chosen. It also meant that a deployment whose variable went missing mailed a client's request, with the client's name and address in it, to whoever that constant named. The address was a decision recorded as a convenience.

The pilot path had already answered this question for itself. `docs/PILOT.md` records that the Telegram bot is the owner's own, with no fallback transport and no default chat, and that with nothing set a request is still stored and its announcement is marked `failed` with `no destination configured`.

## Decision

The decision is the owner's, and it is that a missing notification destination refuses the send.

- **No destination address lives in the notification code.** The module carries no address, no default and no fallback. Two sources and no third: a variable set in the deployment, or an address saved on the page.
- **With neither set, the announcement fails closed.** `resolve_destination` answers an address of `None` with source `unset`, and `announce` records the row as `NOTIFY_FAILED` with a sentence saying what to set, in the shape a missing credential already takes.
- **The refusal names what to set, not a destination that does not exist.** The row says to set the variable or save an address on the page. A refusal that named an address would still be a send.
- **The admin route stops reporting the removed constant.** `GET /api/admin/access-notification` no longer carries a `default` field, because there is no default to report. The page reads `destination`, `source`, `stored` and `conflict`, and no page in this repository read the removed `default` field.
- **The page says the missing case out loud.** `templates/admin.html` carries the sentence: "With neither the variable nor a saved address set, nothing is sent, and the failed row says what to set."

## Alternatives considered

| Alternative | Why it was not chosen |
| --- | --- |
| Keep a default address in the code | A client's request goes to whoever the constant names when a variable goes missing. The address is the owner's decision per deployment, not a property of the repository |
| Refuse the access request itself when no destination is set | The request is still stored, and a stored request nobody hears about is what the admin counts exist to show. The failure belongs on the announcement, not on the client |
| Fall back to the pilot's Telegram chat | The two paths share vocabulary and discipline, not configuration. Telegram sits outside the product boundary and carries no claim text, while an email announcement carries the client's own words to an address |
| Record the change as `answered_by: engine` | The engine did not decide this. Writing the engine as the answer would attribute the owner's decision to the engine, and the record would then read as a decision nobody made |
| Waive the gate with `Engine answer: not required` | The change does decide something a reader would want to find: where a send goes when nothing is configured. A waiver would hide a decision rather than record it |
| Let the transport refuse with the generic credential sentence | It names the wrong thing to set. A reader sent to the credential variable would set a credential and still have no destination |

## Consequences

Positive:

- A deployment that has not chosen a destination sends nothing, and says so, instead of mailing a client's request to an address the repository picked.
- A missing destination is legible: the row carries the variable name and the page to save an address on.
- Both notification paths now answer the same question the same way: no default destination and no fallback transport.

Negative:

- A fresh deployment announces nowhere until someone sets the variable or saves an address. That is the intended cost, and it is stated in the row rather than discovered later.
- Removing the `default` field changes the admin route's answer. No page in this repository read it.

## Evidence

Four tests in `tests/test_access_notification_email.py` hold this, and each is new on the change that carries this record; none of them exists on `main` before it.

- `test_without_a_setting_or_a_variable_there_is_no_destination` (line 157). With the variable deleted and no saved setting, `resolve_destination(store=access)` answers an address of `None`, source `unset`, and `stored` `None`.
- `test_the_module_no_longer_carries_a_default_address` (line 168). The module has no `DEFAULT_DESTINATION` attribute, and the module's own source text contains no `@gmail.com`.
- `test_without_a_destination_the_send_fails_closed_like_a_missing_credential` (line 177). Posting an access request with no variable and nothing saved answers `200` with `{"received": true}` and the request is still stored; its notification row is `NOTIFY_FAILED`, its `last_error` names `ARSENAL_ACCESS_NOTIFY_EMAIL` and contains `save one`, its `destination` is `None` with `destination_source` `unset`, its `attempts` is `0`, and the notifier was never called.
- `test_announce_refuses_before_the_transport_when_no_destination_exists` (line 197). With `RESEND_API_KEY` set, so a credential exists, and no destination, `announce` answers `NOTIFY_FAILED` with `last_error` naming `ARSENAL_ACCESS_NOTIFY_EMAIL`, `attempts` `0`, and no address handed to the notifier.

## What this record does not decide

- It does not choose the address. Which address a deployment announces to is set per deployment, in the variable or on the page.
- It does not decide the transport, the credential, or what the message may carry. Those are unchanged by this record.
- It does not change the pilot path. `docs/PILOT.md` remains the record for the Telegram announcement.

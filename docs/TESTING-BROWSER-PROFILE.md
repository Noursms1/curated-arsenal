# Browser identity for testing

Testing never runs as the user's personal identity. A signup that quietly attaches
his Google account creates an account tied to him, which is not a test artifact.

## The rule

- Before any browser run, ask browser guidance for `accounts.google.com`. It lists
  each available profile and says, per profile, whether its saved browser is signed in.
- Use a profile that guidance reports as **not signed in**.
- Never use a profile it reports as **signed in**.
- Never use the default profile without that check. The default is whatever the
  browser last used, and it has been the personal profile.

## State as of 2026-12-20

- The personal Google session was removed from the browser: signed out, and the
  remembered account removed from the account chooser so his name and address are
  no longer offered.
- A separate profile with no Google session was verified clean on three surfaces:
  `accounts.google.com` (plain sign-in page, empty identifier field), `google.com`
  (sign-in link, no avatar), and the Lyst "Continue with Google" surface that
  failed the night before.
- Nothing else in any profile was changed. Other saved logins stay as they were.

## Hard stops

- Do not create accounts.
- Do not sign in to the user's Google account.
- Do not touch, retry or work around a sign-in prompt or challenge.
- If guidance ever reports a profile signed in to Google again, stop and ask the
  user before any test run.

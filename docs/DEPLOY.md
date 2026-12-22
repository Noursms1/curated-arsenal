# Deploying by hand, when the Git integration is not delivering

The project is `pct-nsm`, team `nours-projects-05cd1450`, production at
`https://pct-nsm.vercel.app/`. Normally a push to `main` deploys. This page is the
route that does **not** depend on the GitHub app, for when it is not delivering.

Nothing here has been run. The token it needs does not exist in the vault.

## Before a deploy: the commit, not the badge

A deploy whose commit is not green in the CI graph is a guess with a URL. The graph is
`engine/ci_graph.py` and the check is one command, against the exact commit being
deployed:

```
python3 scripts/ci_evidence.py gate --repo Noursms1/curated-arsenal --sha <sha>
```

`0` every required job concluded success on that commit; `1` one of them is not green and
the reason names the job and the failing step; `2` the question could not be answered
here, which is not a pass. A required job that is skipped or cancelled is not green, and a
re-run on the same commit is another attempt in the record rather than a replacement for
the failed one. `docs/CI-EVIDENCE.md` is the record and the states.

The words "CI is green" in a message are not this check.

## How to tell whether a deploy happened

Read the live site, not the dashboard:

```
curl -s https://pct-nsm.vercel.app/ | grep -oE 'v=[a-f0-9]{12}' | head -1
```

That value is `static_version()` (`app.py`), which returns
`VERCEL_GIT_COMMIT_SHA[:12]` when the host provides one. It is set at build time from
the commit being built, so it identifies the running build and cannot drift like a
static file. Compare it with the first 12 characters of the commit you expect.

## The CLI path

Runs from the workspace box, in a checkout at the commit to deploy. Node is available
there; `vercel` is not installed and nothing in the vault covers it.

```
cd /downloads/curated-arsenal
git fetch origin main && git checkout -B deploy-main origin/main
git rev-parse --short=12 HEAD          # this is the token the site should serve after

npx vercel@latest pull --yes --environment=production   # writes .vercel/project.json
npx vercel@latest deploy --prod --yes --token "$VERCEL_TOKEN"
```

What each step needs:

| step | needs |
| --- | --- |
| `vercel pull` | the token, and the project linked (`--yes` links by the team and project name in `.vercel/`) |
| `vercel deploy --prod` | the same token; it uploads the working tree, not a git ref, so the checkout must already be at the commit |

Token scope: a Vercel **access token** created at
`https://vercel.com/account/tokens`, scoped to the `nours-projects-05cd1450` team,
with deploy rights on `pct-nsm`. A personal token with access to that team is enough;
no team-wide "owner" scope is needed and none should be asked for.

Credential: **not in the vault today.** The two Vercel entries there are runtime
environment variables for the app (`ARSENAL_SESSION_KEY`, `curated-arsenal admin
secret`), not deploy credentials. A token has to be created and stored as a new login
before this path can be used.

## What this path does not do

- It does not fix the integration. The next push still would not deploy.
- It deploys the working tree, so an uncommitted file in the checkout goes out with
  it. Check `git status --short` is empty first, and that `HEAD` is the commit whose
  token you expect.
- It does not touch project settings, and it creates no deploy hook.

## The routes that were tried and did not work

- **Deployments -> "..." -> Create Deployment**: the dialog accepts a branch, commit
  or URL, but its only submit button is "Create Preview Deployment". It makes a
  preview, not a production deployment, so it was cancelled rather than used.
- **Per-row "Deployment Actions"**: the menu did not open on this browser in several
  attempts; the click lands on an element the page reports as obscured.
- **Disconnect / reconnect on Settings -> Git**: the Disconnect button accepts the
  click and opens no confirmation, which is a flow gated behind a fresh
  authentication. Not forced: disconnecting is the destructive half, and the
  reconnect half is the control that was not working.

## Note for whoever drives the Vercel UI next

On this account the controls do not respond to a plain accessibility-ref click. The
Disconnect button, the per-row deployment menus and the plain click on "Create Token"
all reported `clicked: true` and did nothing. What worked, every time, was a DOM click
on the element found by its text:

```
[...document.querySelectorAll("button")].filter(b => /create token/i.test(b.textContent))[0].click()
```

The same was true of the scope and project comboboxes: they open and their options
select through ref clicks, but the plain click on the closed combobox did nothing. Two
more things worth knowing: the Create Token form is gated behind a 2FA code
("Verify Your Identity", authenticator app, with only "Use a recovery code" as an
alternative - no email or SMS route), and the tokens page itself threw
"Something went wrong" once and needed a reload.

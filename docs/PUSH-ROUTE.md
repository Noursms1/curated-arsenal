# The push route to `Noursms1/curated-arsenal`

Written so a fresh agent does not have to be told this by the agent that happens to
hold it. No value of any credential appears here, and none may be added.

## What a fresh agent does

1. `tools vault list` and find the entry named **`GitHub token (Noursms1/curated-arsenal,
   read-write)`**. It is a login whose only populated subfield is `password`.
2. Materialise it into the sandbox without printing it:

   ```
   tools vault write-file --key password \
     --name "GitHub token (Noursms1/curated-arsenal, read-write)" \
     --return-channel app_chat --json
   ```

   That returns a path and never the value. The path is the vault's slug of the entry
   name, of the form `/home/sandbox/.vault/<slugified-entry-name>-<hex>/password`,
   mode 0600.
3. Point git at an askpass shim rather than a URL or a stored credential:

   ```
   cat > /tmp/askpass.sh <<'SH'
   #!/bin/sh
   case "$1" in
     *Username*) printf '%s' 'x-access-token' ;;
     *) tr -d '\n' < /home/sandbox/.vault/<slug>/password ;;
   esac
   SH
   chmod 700 /tmp/askpass.sh
   GIT_ASKPASS=/tmp/askpass.sh GIT_TERMINAL_PROMPT=0 git push origin HEAD
   ```

   GitHub accepts any username with a token; `x-access-token` is the convention this
   account uses. Never put the token in a remote URL, in a command line, in a log or in
   a commit.

## What the credential is, and what it is not

**The route is the vault entry `GitHub token (Noursms1/curated-arsenal, read-write)`.** It
holds a fine-grained personal access token. The owner created it with Repository access
set to *Only select repositories* and `Noursms1/curated-arsenal` selected - one
repository - and that token page is the authority on the selection.

**It is a token and not an SSH key, whatever it was called when it was handed over.** On
26 December 2026 the owner described the new credential as an SSH key he had made for this
repository. Measured instead of assumed: the stored value is one line of token characters
beginning `github_pat_`, with no `PRIVATE KEY` header anywhere in it. The SSH form of the
remote (`git@github.com:Noursms1/curated-arsenal.git`) is therefore not this route, a
deploy key has no part in it, and an `ssh` identity file is not needed. If the value is
ever replaced with a real key, this section changes with it.

**The route this document replaces is gone.** The owner deleted the wide credential on
26 December 2026; it was what this repository had been pushed with. Anything that still
expects it will fail with a credential error, and the answer is this entry.

## How the scope was checked with reads, and the reading that fooled us

- **This repository is public, so a successful `git ls-remote` with the token proves
  nothing.** It returns the same refs with no credential at all. `Noursms1/Blackbox` is
  public too, so a `200` there proves nothing either. On 26 December a list of public
  repositories made a one-repository token look account-wide; that reading was wrong, and
  it will look convincing to the next agent too.
- **A write-permission probe on the target.** `git push --dry-run` from a clone, to a ref
  that does not exist, sends no update: the server answers with its permission decision
  and nothing is created. Against this repository it was accepted. **Then check the
  claim:** `git ls-remote --heads` afterwards shows no ref with the probe's name. Do that
  every time; a dry run nobody verified is a write nobody noticed.
- **The same probe against another repository of the same account.**
  `Noursms1/Blackbox` answered `403 Permission to Noursms1/Blackbox.git denied to
  Noursms1`. A token scoped to one repository is refused by the next one.
- **A private repository outside the selection.** `Noursms1/RUSTFORGE` answered `403
  Write access to repository not granted` with the token, where the unauthenticated
  request cannot read it at all. A token that cannot see a private repository outside its
  selection is not account-wide.
- A fine-grained token does not report its own scope on any response, and the
  `permissions` block on a repository reports the **user's** role rather than the token's
  grant. The selection is visible on the token page and in what the token can and cannot
  reach; nowhere else.

## Rules this document exists to keep

- A permission is never tested with a write. A `POST` is a change even when it fails.
  `push --dry-run` sends no update and creates no ref, and verifying that it created none
  is part of using it.
- A secret is never printed, copied, encoded or sent through a message. The vault
  materialises it at a path; read that path inside the command that needs it, and delete
  the file when the work is done.
- A route that only one agent knows is a single point of failure. This file is the fix;
  keep it current rather than telling the next agent privately.
- If this route stops working, the fix is a new fine-grained token scoped to this
  repository - not a wider one.

# Admin surface: reconciliation inventory

**What is compared.** `main` at `945ce45` (the old admin page plus `31e2716`'s nine routes and
`dbc884f`'s rename) against the branch `admin-page-decisions-first` at `787d947` (the rebuilt
page, based on `3159604`, which is 32 commits behind).

**How it was produced.** Read out of the two trees, not from memory: `templates/admin.html`
and `static/js/admin.js` at each commit, and the `/api/admin/*` routes in each `app.py`.
`main` has 28 admin routes, the branch 25; the three extra are `/api/admin/ops`,
`/api/admin/ops/assign` and `/api/admin/ops/set`.

**One row per control, counted from the table below.** 7 exist on `main` only (the ops
section and its broken limits button), 9 on the branch only, 23 on both. Two of `main`'s controls are broken as committed (rows 29 and 35) and
one row is a fix that exists only on the branch (row 37).

**The columns.** *Where* is `main`, *branch*, or *both*. *What the merge must do* is one of
keep the branch's, take main's, move main's onto the new page, or retire it with a reason.
*What breaks if it disappears silently* is the sentence a reader would need if the control
vanished.

---

## Decisions and requests

| # | Control | Where | Where the two differ | What the merge must do | What breaks if it disappears silently |
|---|---|---|---|---|---|
| 1 | The three counts: access requests waiting, pilot requests not announced, announcements failed | both | `main` renders the block always, even when every count is zero, and the numbers are text. The branch collapses to one line when all three are zero and makes each count a button that jumps to its table. Same three numbers, same source routes. | Keep the branch's. Retire `main`'s block markup. | The only place the three numbers appear; a pilot request nobody hears about is the failure these numbers exist for. |
| 2 | Requests table | both | `main` lists every request with a Status column and a Decide column, so a decided row prints its status twice. The branch lists only waiting rows, puts decided ones behind a filter, and adds a search. | Keep the branch's. | The table is the only way to decide anything; a merge that kept `main`'s table would also drop the filter and the search. |
| 3 | Approve a request | both | Same route (`POST /api/admin/requests/<id>/approve`). `main` reports to the banner at the top of the page and leaves the row enabled. The branch disables the row, prints the outcome under the row, and shows the key once. | Keep the branch's. | The key is shown once; an approval whose result is off-screen is an approval whose key is lost. |
| 4 | Reject a request, with a written reason | both | Same route. Both require a reason. The branch shows the refusal on the row and keeps the sentence there. | Keep the branch's. | A rejection without a reason is a decision the record cannot explain later. |
| 5 | Delete an access request | branch only | The route (`DELETE /api/admin/requests/<id>`) exists on both trees and is wired on neither page on `main`. The branch has it in the row's menu. | Keep the branch's. | No way from the page to remove a request; the route stays unreachable, which is the defect this work started from. |
| 6 | Pilot: retry the announcement | both | Same route. `main` has a per-row button; the branch has it in the row's menu, greyed once the announcement has gone. | Keep the branch's. | A failed announcement is a request the owner may never hear about. |
| 7 | Pilot: copy the answer | both | Same route. `main` copies and says so in the banner; the branch copies and says so on the row, and falls back to showing the text when the browser refuses the clipboard. | Keep the branch's. | The answer is what the person actually sends; without the control it has to be rebuilt by hand. |
| 8 | Pilot: delete a request | both | Same route. `main` uses `window.confirm`; the branch uses an in-page dialog. | Keep the branch's. | Deletion is the only way to clear the queue. |
| 9 | Read the Telegram chat id | both | Same route. Both show what was read, whether the store kept it, and which source an announcement will use. | Keep the branch's; the sentences are equivalent. | Without it the announcement target cannot be set without a redeploy. |

## Callers

| # | Control | Where | Where the two differ | What the merge must do | What breaks if it disappears silently |
|---|---|---|---|---|---|
| 10 | Move a caller between plans | both | Same route (`POST /api/admin/callers/<id>/plan`). `main` is a select plus a Save plan button in the row. The branch is a menu item that opens a dialog naming each plan's numbers. | Keep the branch's. | The plan sets every ceiling a key runs under. |
| 11 | Re-issue a key | both | Same route. `main` uses `window.confirm`; the branch a dialog that says the old key stops working and the new one is shown once. | Keep the branch's. | Re-issuing silently would leave a caller holding a dead key with no record of why. |
| 12 | Revoke a key | both | Same route (`.../suspend`). Both call it Revoke. `main` confirms with `window.confirm`; the branch with a dialog. | Keep the branch's. | The only control that stops a key immediately. |
| 13 | Reactivate a key | both | Same route (`.../reactivate`). Same difference: `window.confirm` versus a dialog. | Keep the branch's. | A revoked caller cannot be restored from the page. |
| 14 | Temporary limits for one key | both | Same route (`POST /api/admin/callers/<id>/limits`). `main` asks five questions through `window.prompt` in sequence, one field at a time, with no visible form and failures printed at the top of the page. The branch opens one dialog with the three numbers, the reason and the end date, validates them there, and shows a refusal in the dialog and on the row. | Keep the branch's. | The only way to give a key numbers outside its plan; a prompt chain that is dismissed halfway leaves nothing set and says nothing. |
| 15 | Clear a temporary exception | both | Same route (`.../limits/clear`). `main` posts no reason; the branch asks for one and records it. | Keep the branch's. | The audit trail loses why the numbers went back. |
| 16 | Delete a caller | branch only | `DELETE /api/admin/callers/<id>` is wired on neither page on `main`. The branch has it in the menu, with a dialog that says the key goes in the same save. | Keep the branch's. | No way to remove a caller; the route stays unreachable. |
| 17 | The full text of a key's numbers | branch only | The branch shows the compact numbers in the row and the full sentence - quota left, resets, exception end and reason, key expiry, origin, created - on expand. `main` shows the compact numbers only. | Keep the branch's. | The operator acts on numbers without the reason or the expiry beside them. |
| 18 | Caller search, sort, pages | branch only | `main` renders every caller in one table, newest first. The branch searches label, plan, origin and account, sorts four ways, and pages by eight. | Keep the branch's. | With ten suspended keys and a few real ones, the caller being looked for is off the screen. |
| 19 | Every action reports on its own row | branch only | The branch disables the row while a request is in flight and writes the result, or the reason it failed, on a line under that row. `main` writes only to the banner, which sat 1,054px above the viewport where he clicks. | Keep the branch's. This is the defect he reported. | The reported defect returns: a click that changes nothing on screen is indistinguishable from a dead button. |
| 20 | Confirmation drawn in the page | branch only | `main` uses `window.confirm` three times (re-issue, revoke, delete a pilot request) and `window.prompt` five times (the limits chain). A suppressed dialog returns false and the click does nothing at all, with no request and no message. The branch has no `confirm` and no `prompt`; it has one dialog component. | Keep the branch's. | The second cause of the dead button returns, and it is silent by construction. |
| 21 | Rows drawn after a refresh are live | branch only | `main` binds a listener per row at render; the branch delegates one listener per table body, so a row drawn later is live without re-binding. | Keep the branch's. | A second click on a button whose row was redrawn lands on nothing. |
| 22 | A refused secret locks the page and says why | branch only | `main` shows the refusal in the banner and leaves the page unlocked and inert. The branch locks the page and names the reason, including the rotated-secret case on reload, which `main` leaves as an empty message. | Keep the branch's. | The page keeps looking usable while every control refuses. |

## Ops: what a key may run (main only)

| # | Control | Where | Where the two differ | What the merge must do | What breaks if it disappears silently |
|---|---|---|---|---|---|
| 23 | Ops inventory: each key's set and tool count | main only | The branch predates the panel; it has no ops section at all. `main` reads `GET /api/admin/ops`. | Move onto the new page, as its own section, reading the same route. | The only view of which tools a key may run, and the "hunting set counted from the run log" line beside it. |
| 24 | Assign a set to a key | main only | `POST /api/admin/ops/assign` with a set name, from a select in the row. | Move onto the new page unchanged in behaviour. | A key's ceiling can only be changed by editing a file. |
| 25 | Runs nothing | main only | `POST /api/admin/ops/assign` with an empty set, behind `window.confirm` on `main`. | Move onto the new page, with the in-page dialog rather than `confirm`. | The way to stop a key running anything without revoking it. |
| 26 | Sets table: the tools in each set, and Save set | main only | `POST /api/admin/ops/set` with the tool ids as a comma-separated field. | Move onto the new page unchanged in behaviour. | Editing a set becomes a commit. |
| 27 | The ops log: recent set and assignment changes | main only | `GET /api/admin/ops`, rendered as a list. | Move onto the new page. | The only record of who changed a set and when. |
| 28 | "Hunting set counted from the run log" line | main only | `main` prints the count above the sets table from the same route. | Move onto the new page with the ops section. | A number about the programme that nothing else on the page carries. |
| 29 | Limits button inside the ops row | main only | **Broken as committed.** The handler posts to `/api/admin/callers/' + row.label + '/limits`, but the ops inventory rows carry `key_label`, not `label`, so the URL is `/api/admin/callers/undefined/limits` and the route answers 404. | Do not carry it over. The new page's per-caller limits (row 14) is the replacement, and the ops row should not carry a second limits control. | If it were carried over unchanged, it would look like a working control and 404 on every click - a worse outcome than not having it. |

## Records: what a key has done

| # | Control | Where | Where the two differ | What the merge must do | What breaks if it disappears silently |
|---|---|---|---|---|---|
| 30 | Usage: what each key did | both | Same route (`GET /api/admin/usage`). `main` renders the first eight fields of each raw object into an unlabelled table, with no filter. The branch renders named columns, filters by key, and shows counts by key and by outcome. | Keep the branch's. | The record that answers a question about a key after the fact. |
| 31 | Run history | both | Same route (`GET /api/admin/history`). `main` raw objects; the branch named columns, newest first, with the owner named. | Keep the branch's. | The list a run is chosen from. |
| 32 | One run record | both | Same route (`GET /api/admin/history/run/<id>`). `main` requires a run id to be pasted into a field; the branch opens it by clicking the row, and shows the fields, the findings and the whole record behind a disclosure. | Keep the branch's. | Pasting an id is the only way in on `main`; a merge that dropped the row click would leave that. |
| 33 | Key changes: the audit trail | both | Same route (`GET /api/admin/events`). `main` raw objects; the branch names the change, shows before and after, and carries the reason and the actor. | Keep the branch's. | The only place a number that moved can be read back with why. |
| 34 | Deletions log | both | Same route (`GET /api/admin/deletions`). `main` raw objects; the branch named columns, with the maintenance block beneath. | Keep the branch's. | What is left of a deleted caller, and the only proof a deletion happened. |
| 35 | Claim unowned runs | both | **`main`'s is broken as committed**: it posts no body, and the route requires a label (`label_required`, 400), so the control cannot succeed. The branch asks for the label in a dialog and reports the record's own sentence. | Keep the branch's. | Runs kept before owners existed stay unreadable by their owner, with a button that appears to fix it. |
| 36 | Limits migration | both | Same route (`POST /api/admin/limits/migrate`). `main` prints the raw JSON in a span; the branch names the keys converted and what each became. | Keep the branch's. | A key carrying a null ceiling stays undefined, and nothing on the page says so. |

## The page itself

| # | Control | Where | Where the two differ | What the merge must do | What breaks if it disappears silently |
|---|---|---|---|---|---|
| 37 | The summary line | both | `main` prints `... · state store: ` + `session.access.state_store || 'unknown'`. The health change (`3159604`) removed that field from `/api/admin/session`, so **`main` prints "state store: unknown" today**. The branch prints counts only, because the API no longer reports the store. | Keep the branch's. **This is the fix he named; it exists only on the branch.** | A false statement where a fact used to be: a reader learns the page does not know where its state lives. |
| 38 | Footer: the commit, the branch, the deployment, and the way back | branch only | `main` has no footer. The branch names the commit and the branch it was built from, the deployment host, the environment, and links to `/`. | Keep the branch's. | A screenshot cannot be traced to a commit, and a page with no way back to the site is a page a reader has to edit the URL to leave. |
| 39 | The admin gate | both | Unchanged on both sides: one secret, `X-Arsenal-Admin`, `sessionStorage`, no cookie, no server-side session. The branch did not touch it. | No change. | Anything here is a change to how the surface authenticates, which was out of scope for both branches. |

---

## What the merge has to do, in order

1. **Start from the branch.** It carries the page; `main`'s page is temporary.
2. **Move the ops section across** (rows 23-28): the inventory table, Assign, Runs nothing, the
   sets table and Save set, the log, and the hunting-set line. All six read the same three
   routes and none of them exist on the branch. This is the whole of what `main` gained on the
   page, apart from the records block.
3. **Do not move the ops-row Limits button** (row 29). It is broken where it stands and the
   branch's per-caller dialog replaces it.
4. **Take the branch's records section** (rows 30-36) in place of `main`'s generic table, and
   check the two that are broken on `main` (29, 35) are not reintroduced by a merge that keeps
   `main`'s handlers.
5. **Keep row 37** - the `state store: unknown` fix - and say so in the merge commit, because it
   is invisible: nothing fails if it is lost, the page just starts lying again.
6. **Leave the gate alone** (row 39).

## Rows where I cannot tell which side is right

- **Row 25, Runs nothing**: `main` puts it behind `window.confirm`. I have recorded the branch's
  position (in-page dialog) as the merge action because it is the same dialog the branch uses
  for every other destructive action, not because `main` is wrong about the intent.
- **Row 9, the Telegram chat id**: the two sentences differ in wording but carry the same three
  facts. Either is defensible; I have said "keep the branch's" because it sits in the section
  head rather than in a paragraph, and that is a layout choice, not a correctness one.
- **Rows 23-28, the ops section**: the branch predates it, so there is nothing to compare. What
  I cannot tell from the trees is whether the ops section was meant to live inside the callers
  table or beside it; `main` has it as a separate panel with the caller's limits repeated in the
  row, which is the duplication the rebuilt page removes everywhere else. Someone who knows the
  intent should say where it goes on the new page.

---

## What was done on the reconciliation branch

Branch `admin-merge-reconciliation`, cut from `main` at `945ce45`. It carries the rebuilt
page (rows 1-22, 30-34, 36, 38-39), the preview store separation, and the ops section moved
across from `main`.

**Moved onto the new page, redesigned where the page's rules differ:**

- Row 23, the ops inventory - a table of key, set and tool count, with one menu per row.
- Row 24, assign a set - a menu item that opens a dialog naming each set and its size,
  instead of a select and a button in the row.
- Row 25, runs nothing - the same dialog, danger-marked, instead of `window.confirm`.
- Row 26, the sets table - each set's tool count and review date, with "Edit the tools…"
  opening a dialog for the comma-separated ids. Same route, same list-not-pattern rule.
- Row 27, the ops log - under a disclosure at the foot of the section, newest first.
- Row 28, the hunting-set line - in the section head, same sentence and same route.

**Retired, with the reason:**

- Row 29, the limits button inside the ops row. It never worked (`row.label` on a row that
  carries `key_label`, so every click went to `/api/admin/callers/undefined/limits`), and it
  is a duplicate of the per-caller control that already exists on the caller's row (row 14).
  The ops section is assignment only; a key's numbers are set in one place.

**Redesigned rather than moved as it stood:**

- Row 35, claim unowned runs. `main`'s posts no body and the route requires a label, so it
  could never succeed. The branch's version asks for the label in a dialog and reports the
  record's own sentence - and it was already on the branch, so nothing was moved.
- Rows 30-34 and 36, the records. The branch's named tables replace `main`'s generic
  eight-field dump of each raw object.

**Kept because only the branch had them:** rows 5, 16-22, 38 - the two DELETE controls, the
limits full text, search/sort/pages, row-level action state, in-page dialogs, delegated
listeners, the lock on a refused secret, and the footer.

**Row 37, the `state store: unknown` fix**, is on the branch and is now held by two tests in
`tests/test_admin_surface.py`: `test_the_summary_line_never_claims_a_store_it_was_not_told`
fails if the page reads `state_store` again or prints `unknown` in its summary line, and
`test_the_session_answer_carries_no_state_store` records why - the session answer does not
carry the field, so a page that printed it would be inventing an answer.

**Not merged.** `main` is red from `40465ca` to `2d7d7b1`, and the rule is fixes only until CI
is green. The merge happens when it is, and the branch is not pushed to a preview either: the
preview environment variables and Deployment Protection are the owner's to set.

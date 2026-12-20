# Negatives

Checks that came back clean, written down so the next run does not spend the
same requests finding out again. A negative belongs here only when it has a
**passing control**: a check whose control failed proves nothing and is not a
negative, it is an unfinished check.

Each entry carries the request lines, the statuses, and the shape of the check
so it can be repeated in one command if the target changes.

## Superhuman - Coda API token is enforced as read-only

Date: 2026-12-20. Target: `coda.io/apis/v1`, a token named
`hackeronetester ctf probe` with permission Read only, against a document the
test account owns.

**Result: no finding.** Both write classes refused, both reads pass.

| # | request | status | note |
| --- | --- | --- | --- |
| 0 | `GET /apis/v1/whoami` | 200 | `{"loginId":"nsmsos30+hackeronetester@gmail.com","tokenName":"hackeronetester ctf probe","scoped":true}` - the token is live and scoped |
| 1 | `GET /apis/v1/docs/4VOI22pmp2` | 200 | control: the token reads this doc |
| 2 | `PATCH /apis/v1/docs/4VOI22pmp2` body `{"title":"..."}` | 403 | `{"statusCode":403,"statusMessage":"Forbidden","message":"The access token used does not grant access to this resource or it does not exist."}` |
| 3 | `GET /apis/v1/docs/4VOI22pmp2` | 200 | title unchanged: the refusal did not half-apply |
| 4 | `POST /apis/v1/docs/4VOI22pmp2/pages` body `{"name":"..."}` | 403 | same body as row 2 |
| 5 | `GET /apis/v1/docs/4VOI22pmp2/pages` | 200 | control for that path: it exists and the token can read it, so row 4 is the write refused, not the route missing |

**The doc id in the API is `4VOI22pmp2`, not the `d4VOI22pmp2` in the browser
URL.** The first attempt used the URL form and got 404 on both the read and the
write. A 404 on a write is not a refusal, and only the read control told the two
apart. Any future run that skips the control will report the wrong thing.

## Superhuman - the Import menu has no URL fetcher

Date: 2026-12-20. Surface: doc menu -> `Import` (a hover submenu, not a dialog).

**Result: no finding.** No importer takes a URL we supply.

| importer | input | fetches our URL |
| --- | --- | --- |
| Confluence, Quip, Notion, Trello, Airtable | third-party account (OAuth) | no |
| Google Docs | account picker, opens an OAuth connect window (seen) | no |
| Excel / Sheets | `Upload XLSX file`, drag-and-drop, 50 MB cap (seen) | no |
| CSV, Markdown | file upload | no |

Excel/Sheets and Google Docs were opened and read. The other five are named
integrations whose account-picker shape is the same; they were not opened, and
this entry says so rather than implying otherwise.

Combined with `docs/SCOPE-CALLS.md`, this closes the loopback lead for this
product: the only URL-driven fetch it makes is the unfurl path
(`POST /api/oembedResolve`), which the program excludes by name.

## How to repeat a check here

Take the request lines as written, run the control first, and compare the write
status against the control's. If the control fails, the check has not run.

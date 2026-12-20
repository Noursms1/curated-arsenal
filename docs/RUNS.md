# Runs

One line per run, newest first. This is the hunt without a dashboard: if a run is
not here, it did not happen, and if a verdict is not here, it was not decided.

The verdict column uses the only three states a check may have: **refuses** (the
target did not do the thing), **answers** (it did, and the row carries a pair), or
**not tested** (the check could not run, and the reason is in the row).

Runs from `2026-12-20 18:20` onward were executed by the app itself through
`POST /api/recon` and `POST /api/smart_scan`, with `ARSENAL_STATE_PATH` outside the
repository, so the gate and the pair are live on their results. Earlier runs that
evening were the same catalogue tools driven directly, which means they carry a
verdict but no run record.

| time (UTC) | program | host | tool | requests | verdict | state |
| --- | --- | --- | --- | --- | --- | --- |
| 16:20:46 | superhuman | coda.io/login?continueTo=/ | smart_scan (`gql_assessor`, `open_redirect_advanced_30_bypass_payload`, `sql_injection_error_based_time_based_boo`, `ssrf_fetch_probe`, `xss_reflected`) | 5 tools | 3 "high" SSRF markers, **false, fixed** in `785398a` (re-run: refuses); 1 "high" SQL injection marker **still open** - the boolean judge compares responses of a page that varies per request | run `r_b48ea8143d2342`, attested |
| 16:20:46 | superhuman | docs.superhuman.com/docs?q=arsenal | smart_scan (same five) | 5 tools | 4 "high" SSRF markers, **false, fixed** in `785398a`: a CDN 403 read as a fetch, and a length difference from the echoed value. Re-run after the fix: **refuses**, 0 findings | run `r_5b3e518e245e12`, attested |
| 16:20:07 | superhuman | docs.superhuman.com | smart_scan (`gql_assessor`, `open_redirect_advanced_30_bypass_payload`, `sql_injection_error_based_time_based_boo`, `ssrf_fetch_probe`, `xss_reflected`) | 5 tools | **not tested** for four of the five (each says why: no GraphQL endpoint, no parameter to inject, no URL parameter to fetch); **refuses** for open redirect | run `r_fc19e195f49d13`, scope attested, 0 findings |
| ~15:30 | superhuman | coda.io/login | open redirect (`continueTo`) | 3 | **not tested** at the hop that matters - the first hop carries the value URL-encoded to `/signin`, and the post-sign-in hop needs a completed sign-in with the crafted parameter | manual, control + payload |
| ~15:30 | superhuman | docs.superhuman.com | xss_reflected on `?q=` | 4 | **refuses** - 4 payloads, none reflected unencoded, 0 requests failed | catalogue tool |
| ~15:29 | superhuman | settings.superhuman.com | methods, CORS, cookies | 10 | **refuses** - nothing raised | catalogue tools |
| ~15:29 | superhuman | id.superhuman.com | methods, CORS, cookies | 10 | **refuses** - every verb 302 with the identical CloudFront response | catalogue tools; one earlier attempt exited 1 transiently and was re-run |
| ~15:29 | superhuman | gateway.superhuman.com | methods, CORS, cookies | 10 | **refuses** - nothing raised | catalogue tools |
| ~15:29 | superhuman | superhuman.com | methods, CORS, cookies | 8 | **answers** on 6 markers, all then rejected: 5 cookie-flag markers excluded by the program's "security headers without a working exploit" class, and 1 CORS marker whose claim the captured bytes did not support (`ACAO: *` with no `Access-Control-Allow-Credentials`) - the pair sits `unverified` | catalogue tools + gate |
| ~15:20 | superhuman | dev.codacontent.io | DNS + connection | 3 | **out of scope** - loopback record, information disclosure class; recorded in `docs/SCOPE-CALLS.md` | manual |
| ~15:18 | superhuman | docs.superhuman.com | unfurl endpoint discovery | 0 | **closed** - the fetcher is `POST /api/oembedResolve`, excluded by name | app bundle + network log |

## What a line must carry

Time, program, host, tool, how many requests it sent, the verdict, and the run id
when the app produced one. A row without a verdict is a run that has not finished,
not a clean one.

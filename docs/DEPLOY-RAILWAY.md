# Deploying to Railway

Vercel runs this app as a serverless function: a 60-second cap, no writable disk,
and a Git integration that has been holding a permission request. Railway runs it
as an ordinary container with an open network and a volume, which is what the
pipeline needs.

## What the app needs from the platform

| need | why | where it is met |
| --- | --- | --- |
| a port from the environment | `app.py` used to hardcode 5000 | `PORT`, read in `__main__`; the local default is unchanged |
| a start command | the repo has no `Procfile` | `railway.json` -> `python app.py` |
| a persistent state store | run history and API keys are written per run | `ARSENAL_STATE_URL` + `ARSENAL_STATE_TOKEN` (Redis REST) or `ARSENAL_STATE_PATH` on a volume |

`engine/access.py::state_store_from_env` decides: a Redis REST URL **and** token
win; otherwise a JSON file at `ARSENAL_STATE_PATH`, defaulting to
`data/access/state.json`. On a serverless filesystem the file store is read-only
and a write fails with a clear error - which is why Run History did not persist on
Vercel.

## Two ways to satisfy the state store

- **A volume plus the file store.** Mount a volume and set
  `ARSENAL_STATE_PATH=/data/state.json`. No second service, no token, nothing to
  rotate. The cost is the volume itself.
- **Upstash Redis over REST.** Set `ARSENAL_STATE_URL` and `ARSENAL_STATE_TOKEN`
  from the Upstash console. The free tier covers this workload; it costs a second
  account and a token to rotate.

The file store on a volume is the smaller number of moving parts; the REST store
is the one that survives the container being replaced rather than restarted. Pick
per what the deployment is for.

## Secrets

Generate them for this service; do not copy the Vercel values. They live in the
vault and are set as service variables, never in a commit and never printed:

- the session key the app signs with,
- the admin secret,
- the API key a caller presents (`scripts/add_key.py --label ... --out <file>`,
  then store the plaintext in the vault; only the hash is committed).

## Proof before hunting from it

1. `GET /` answers from the service URL.
2. One attested scan against an in-scope host runs to completion.
3. The run appears in Run History **after the service is restarted**.
4. The secret scan over the whole report is clean.

A deployment that answers but loses its history is the Vercel failure again with a
different logo, so step 3 is the one that decides.

## HackerOne credentials

`_hackerone_credentials()` reads `X-HackerOne-Username` and `X-HackerOne-Token`
from the request only. There is no environment fallback, so a scan sent without
those headers runs in attested mode. Adding an env fallback is a small change in
one function, but it changes what authorises a scan, so it is a decision rather
than a chore.

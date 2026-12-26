# Preview deployments read their own store

A Vercel preview inherits the production environment variables. For any page that reads the
state store that is a trap: the preview lists production's records, and an action on it
changes what production does. Deployment Protection is a second layer over that separation,
not a substitute for it, and it is a dashboard setting that neither this repository nor an
agent can read or set. So the separation is made in the code, where it holds whether or not
anyone turns the setting on.

## What decides it

`engine/environment.py`. The environment is `ARSENAL_ENV` when that is set - which wins -
and otherwise `VERCEL_ENV`. With neither set this is a local run and nothing is renamed: a
developer's machine already has its own file and no production store to collide with.

Anything that is not `production` is a preview.

## What a preview gets instead

| what | production | preview |
| --- | --- | --- |
| Redis prefix | `arsenal:access:v1` | `arsenal:access:v1:preview` |
| state file | `data/access/state.json` | `data/access/state.preview.json` |
| key file | `config/api_keys.json` | `config/api_keys.preview.json` (no keys) |
| contents | whatever the deployment has | the fabricated records in `data/preview/fixtures.json` |

The name is derived from the configured one and can never equal it, so a preview needs no
second variable to be set and cannot fall back to the production name when one is missing.
Every store in this codebase - usage, history, the pilot book, quotas, sessions - derives
from `access.state_store_from_env`, so the one place the separation has to hold is the one
place it is made. `engine/keys.py` replaces the committed key file on a preview, so no
production key authenticates there and no production caller is listed.

## What a preview shows

`engine/preview_data.py::ensure_seeded()` writes `data/preview/fixtures.json` into the
preview's store: three callers, six access requests (one waiting), two pilot requests whose
announcements failed, twelve usage entries, four runs, the audit trail and two deletions.
It runs only on a preview, and only when the store holds no callers, so a second instance
or a cold start does not seed twice. The records are made up; no production record was
copied into them.

A page that reads the store should call it once per render:

```python
preview = environment.is_preview()
if preview:
    preview_data.ensure_seeded()
return render_template(..., preview=preview, environment_name=environment.environment())
```

`/admin` does exactly that (`app.py`), and `templates/admin.html` draws the band:

```html
{% if preview %}
<div class="admin-preview-band" role="status" aria-label="Preview deployment">
    <strong>PREVIEW</strong>
    <span>This is not the live site. Every caller, request and record on it is made up,
    it reads a store of its own, and nothing you do here reaches production.
    Environment: <code>{{ environment_name }}</code>.</span>
</div>
{% endif %}
```

Any other page that lists or changes store records should carry the same band, for the same
reason: a preview that looks like the real thing is a preview someone will act on.

## How it is held

`tests/test_preview_isolation.py`:

- a preview gets a document of its own, for a file and for the Redis prefix;
- it cannot read the production document, and it cannot write it - proved by putting a
  marker in a production-shaped file and showing the preview neither sees it nor creates it;
- a production key does not resolve on a preview;
- the fixtures are what the page shows, and no committed caller appears;
- the store is seeded once, and never on production;
- the band is on a preview page and not on a production one.

Run them with `python3 -m pytest -q tests/test_preview_isolation.py`.

## What this does not do

Deployment Protection for preview deployments is still the owner's dashboard setting. The
separation above means a preview cannot touch production's records; it does not decide who
may open the preview. A preview URL that is public is a preview anyone can read, even if
everything on it is made up.

# The callback host

A blind finding gives nothing back in the response. The proof arrives somewhere
else, later, from a server we do not control: a DNS query, an HTTP request, an
SMTP connection. `engine/oast.py` is that somewhere else.

## One setting moves it

| setting | what it does |
| --- | --- |
| `ARSENAL_OAST_DOMAIN` | The domain callbacks use. Set it and nothing is registered anywhere: the labels are built under your domain. |
| `ARSENAL_OAST_SERVER` | Which interactsh server to register with when no domain is set. Default `https://oast.pro`. |

Until a domain is configured, the module registers with a public interactsh
server, keeps the keypair, and hands out hosts under that server. Moving to
`oast.<your domain>` later is `ARSENAL_OAST_DOMAIN=oast.<your domain>` and
nothing else.

## What a tool receives

Every tool subprocess is started with two names in its environment:

- `ARSENAL_OAST_HOST`: a complete callback host, `<33 characters>.<domain>`
- `ARSENAL_OAST_URL`: the same host as an `http://` URL

Both are absent when the deployment has no callback host. Nothing is asked of
the tool and nothing has to be set per run.

The 33 characters are the protocol's, not ours: the first 20 are the
correlation id the server attributes interactions to, the last 13 are unique to
that host. A tool can use the host as it is, or put its own label in front of
it; either way the 33-character label is what the server finds.

A tool reads the host with:

```python
import os
host = os.environ.get("ARSENAL_OAST_HOST", "")
if not host:
    ...  # no callback host on this deployment: say so, do not invent one
```

## The contract between a tool and the engine

A tool subprocess holds the host and nothing else: no store, no key, no way to
read the callback service. So the tool says what it sent and stops there, and
the engine asks what came back.

The tool prints, in its JSON output:

```json
{"callback": {"host": "<the exact host used>",
              "payloads": ["<the exact payload strings>"],
              "sent": true}}
```

`engine/runner.py` reads that block after the subprocess exits, and only when
the block is there. It polls once, matches interactions by the host's
33-character label, and writes into the same block:

- `proven: true` with `interaction` (and up to five `interactions`), when a
  matching interaction came back;
- `proven: false, reason: "nothing_came_back"`, when the service answered and
  nothing arrived;
- `proven: false, reason: "no_interaction"`, when interactions came back for a
  different host;
- `proven: false, reason: "callback_service_unavailable"` with a `message`,
  when the service could not be asked. That is not a clean negative and it does
  not read like one.

A run that sent no callback block is never polled, so nothing pays for this
except the runs that asked for it.

When a callback is proven, the finding that carries the host or one of the
payloads gets the interaction as evidence and its confidence becomes `certain`.
A finding that carries neither is left alone: a callback proves the payload it
carried, not every finding in the same run.

## The proof

```bash
python -m engine.oast --verify
```

registers if it has to, takes a host, asks for a callback nobody else could have
made, and prints the interactions that came back, decrypted, with `matched`
saying whether its own probe arrived. Exit code 0 means the round trip worked,
1 means the callback never came back, 2 means the service could not be used.

`--host` prints exactly what a tool would receive. `--deregister` gives the id
back so the server stops keeping our interactions.

## What is kept, and where

The registration lives in the deployment's state store (Redis in production,
a JSON file locally) under an OAST key of its own: the server, the domain, the
correlation id, the secret, and the private key that decrypts what comes back.

The private key is sealed with `ARSENAL_SESSION_KEY` when the deployment has
one, the same key the test-account sessions use. Without it the key is kept as
the store keeps everything else and the record says `sealed: false`. It is never
put in a report, a finding, an export or a tool's environment.

## Decryption, because it is not obvious

The protocol is RSA plus AES-CTR, and getting it wrong looks like a working
client that never receives anything:

1. `/poll?id=<correlation id>&secret=<secret>` returns `aes_key` and `data`.
2. `aes_key` is base64 of a 32-byte AES key, wrapped with RSA-OAEP(SHA-256).
3. Each `data` entry is base64 of `iv || ciphertext`, where `iv` is the first
   16 bytes and the cipher is **AES-CTR**. It is not GCM: a tag check against
   this shape fails on every record.

# Dependencies

`requirements.txt` used to list three packages: Flask, gunicorn, requests. The
tools in `data/scripts` import seventeen third-party modules, so tools failed
at run time with `ModuleNotFoundError`. `crtsh` was the reported one: it
imports `certifi` directly, so it died on the first call.

## How the list is kept honest

```bash
python scripts/audit_imports.py           # report
python scripts/audit_imports.py --check   # exit 1 on a gap; runs in CI
```

The audit parses every Python file in `data/scripts`, `engine`, `tests`,
`app.py` and `build_arsenal.py`, sorts imports into standard library and
third-party, maps each module to the distribution that provides it, and
compares that set against `requirements.txt` and `requirements-dev.txt`. CI
fails if an import has no declared package, and `tests/test_scripts.py` asserts
the same thing from inside the test suite.

## Module to package

| import | package | tools |
| --- | --- | --- |
| `requests` | `requests` | 100 files |
| `markdown` | `markdown` | the sample pack page |
| `urllib3` | `urllib3` | 10 |
| `certifi` | `certifi` | 3 |
| `dns.*` | `dnspython` | 10 |
| `bs4` | `beautifulsoup4` | 5 |
| `pefile` | `pefile` | 5 |
| `jwt` | `PyJWT` | 3 |
| `yara` | `yara-python` | 3 |
| `boto3`, `botocore` | `boto3`, `botocore` | 3 |
| `oletools.olevba` | `oletools` | 2 |
| `dotenv` | `python-dotenv` | 2 |
| `zxcvbn` | `zxcvbn` | 2 |
| `azure.storage.blob` | `azure-storage-blob`, `azure-core` | 2 |
| `cryptography.hazmat` | `cryptography` | 1 |
| `eth_utils` | `eth-utils` + `eth-hash[pycryptodome]` | 1 |

## Two traps found while fixing this

**A package name that moved.** `zxcvbn` on PyPI is now 4.x; pinning
`zxcvbn>=0.4.4` matches nothing and pip refuses the whole install. The pin is
`zxcvbn>=4.4.28,<5`, verified against the index.

**A package that imports and still fails.** `eth-utils` installs fine and
`from eth_utils import keccak` succeeds, but calling it raises `ImportError`
unless a keccak backend is present. `eth-hash[pycryptodome]` supplies it. The
audit records this in `RUNTIME_COMPANIONS`, and `wallet_address_validator`
degrades to `checksum_verified: false` instead of returning a wrong checksum.

## Deploy size

The cloud SDKs are the heavy part: `boto3` + `botocore` and the Azure SDK are
most of the bundle. If a Vercel function exceeds its unzipped size limit, drop
the `boto3`/`botocore`/`azure-*` block from `requirements.txt`; the five tools
that use them then answer `dependency_missing` with the package name instead of
crashing, and everything else keeps working. Keep `certifi`: it is the fix for
the reported failure.

## Version pinning

Every pin has a lower bound at a version the tools work with and an upper bound
at the next major release. `tests/test_scripts.py` fails if a pin loses its
upper bound, so an unconstrained dependency cannot creep back in.

## Checking an environment

`requirements.txt` is the declaration. `scripts/check_deps.py` is the check that
the environment satisfies it: it resolves every third-party module the tools
import and names the ones it cannot import.

```bash
python scripts/check_deps.py           # report
python scripts/check_deps.py --check   # exit 1 when anything is missing
```

Run it wherever the app runs. The runner hands a tool subprocess the same import
path this interpreter has, so a module that imports in this check is a module a
tool can import.

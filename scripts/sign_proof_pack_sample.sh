#!/usr/bin/env bash
# Sign the synthetic sample outside CI, with the case's one test-only key.
#
# The key never goes to a runner. This runs where the encrypted keystore and the
# passphrase are, which is this box: the passphrase comes out of the vault into a
# 0600 file for the length of one command, the keystore is decrypted into a temp
# directory that is shredded on exit, and what leaves is a signed APK and a
# manifest that says which commit and which build it came from.
#
# Usage:
#   sign_proof_pack_sample.sh <unsigned.apk> <unsigned.json> <passphrase-file>
#
# Inputs:
#   unsigned.apk      what scripts/build_proof_pack_sample_apk.sh --unsigned built
#   unsigned.json     the record that build wrote: source commit, file hash, entry digests
#   passphrase-file   the vault's passphrase, written by `tools vault write-file`
#
# Environment:
#   KEYSTORE_ENC   the encrypted keystore (default /workspace/.proof-pack-sample/
#                  northwind-tickets-testonly.p12.enc)
#   KEY_ALIAS      the key's alias in the keystore (default proofpacksample)
#   APKSIGNER      apksigner to use (default /workspace/.tools/build-tools-34/apksigner)
#   CASE_DIR       where sample.apk and signed.json go (default cases/proof-pack-sample)
#
# What it writes: <CASE_DIR>/sample.apk and <CASE_DIR>/signed.json, and nothing
# else. It refuses, and writes neither, if the certificate is not the pinned one or
# if the signed content is not the content the unsigned build had.
set -euo pipefail

unsigned=${1:?usage: sign_proof_pack_sample.sh <unsigned.apk> <unsigned.json> <passphrase-file>}
record=${2:?usage: sign_proof_pack_sample.sh <unsigned.apk> <unsigned.json> <passphrase-file>}
passfile=${3:?usage: sign_proof_pack_sample.sh <unsigned.apk> <unsigned.json> <passphrase-file>}

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
case_dir=${CASE_DIR:-$here/cases/proof-pack-sample}
keystore_enc=${KEYSTORE_ENC:-/workspace/.proof-pack-sample/northwind-tickets-testonly.p12.enc}
alias_name=${KEY_ALIAS:-proofpacksample}
apksigner_bin=${APKSIGNER:-/workspace/.tools/build-tools-34/apksigner}
signer_json="$case_dir/signer.json"

for f in "$unsigned" "$record" "$passfile" "$keystore_enc" "$signer_json"; do
  if [ ! -f "$f" ]; then
    echo "refusing: $f is not here" >&2
    exit 1
  fi
done
if [ ! -x "$apksigner_bin" ]; then
  echo "refusing: apksigner is not executable at $apksigner_bin" >&2
  exit 1
fi

work=$(mktemp -d)
cleanup() {
  # Everything that was plaintext for the length of this command goes now, and the
  # keystore is overwritten rather than unlinked so the blocks are not left behind.
  if [ -f "$work/keystore.p12" ]; then
    shred -u "$work/keystore.p12" 2>/dev/null || rm -f "$work/keystore.p12"
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# The passphrase is read from the file into the environment of the commands that
# need it, never echoed, never in an argument anyone can read from ps.
KP=$(cat "$passfile")
if [ -z "$KP" ]; then
  echo "refusing: the passphrase file is empty" >&2
  exit 1
fi
export KP

openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in "$keystore_enc" -out "$work/keystore.p12" -pass env:KP
chmod 600 "$work/keystore.p12"

"$apksigner_bin" sign --ks "$work/keystore.p12" --ks-key-alias "$alias_name" \
  --ks-pass env:KP --out "$work/sample.apk" "$unsigned"

observed=$("$apksigner_bin" verify --print-certs "$work/sample.apk" \
  | sed -n 's/^Signer #1 certificate SHA-256 digest: //p' | head -1 | tr 'A-F' 'a-f')
pinned=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['sha256'].replace(':','').lower())" "$signer_json")
if [ "$observed" != "$pinned" ]; then
  echo "refusing: the keystore signs with $observed, and $signer_json pins $pinned" >&2
  exit 1
fi

signed_sha=$(sha256sum "$work/sample.apk" | cut -d' ' -f1)
unsigned_sha=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['apk']['sha256'])" "$record")
source_commit=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['source_commit'])" "$record")
build_tools=$(python3 -c "import json,sys; print((json.load(open(sys.argv[1])).get('toolchain') or {}).get('build_tools',''))" "$record")
platform=$(python3 -c "import json,sys; print((json.load(open(sys.argv[1])).get('toolchain') or {}).get('platform',''))" "$record")

python3 - "$work/signed.json" "$source_commit" "$unsigned_sha" "$signed_sha" \
  "$observed" "$build_tools" "$platform" "$(basename "$unsigned")" \
  "$(wc -c < "$work/sample.apk")" "$("$apksigner_bin" version)" <<'PY'
import datetime, json, sys
out, commit, unsigned_sha, signed_sha, cert, build_tools, platform, name, size, apksigner = sys.argv[1:]
document = {
    "schema": "proof-pack-signed/1",
    "source_commit": commit,
    "unsigned": {"name": name, "sha256": unsigned_sha},
    "signed": {"name": "sample.apk", "bytes": int(size), "sha256": signed_sha},
    "certificate_sha256": cert,
    "excluded": ["META-INF/"],
    "toolchain": {"build_tools": build_tools, "platform": platform, "apksigner": apksigner},
    "signed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "signed_outside_ci": True,
    "note": ("Signed on the operator's box with the case's one test-only key. The "
             "certificate is named test-only and this key never signs a customer "
             "build."),
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(document, handle, indent=1)
    handle.write("\n")
PY

# The same check CI will make, run here first so a bad signature never reaches a
# commit. It refuses a wrong key, a manifest that does not match the file, and any
# entry whose content differs from what the source built.
if ! python3 "$here/scripts/verify_signed_sample.py" check \
  --signed "$work/sample.apk" \
  --manifest "$work/signed.json" \
  --unsigned "$unsigned" \
  --source-commit "$source_commit" \
  --signer "$signer_json"; then
  echo "refusing: the signed build failed its own check; nothing was written to $case_dir" >&2
  exit 1
fi

mkdir -p "$case_dir"
mv "$work/sample.apk" "$case_dir/sample.apk"
mv "$work/signed.json" "$case_dir/signed.json"
echo "signed $case_dir/sample.apk"
echo "  certificate sha256 $observed (the pinned test key)"
echo "  source commit      $source_commit"
echo "  unsigned sha256    $unsigned_sha"
echo "  signed sha256      $signed_sha"

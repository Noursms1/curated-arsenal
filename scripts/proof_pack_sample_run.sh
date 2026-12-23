#!/usr/bin/env bash
# The local run the proof pack's supported claim rests on.
#
# Runs on the runner after the emulator has booted, from the proof-pack-sample job
# in .github/workflows/proof-pack-sample.yml. A file rather than inline YAML
# because the emulator action runs its `script:` one line at a time with `sh -c`.
#
# It does three things and nothing else: install the synthetic build and the
# zero-permission harness, send one ordinary SEND intent to the exported activity
# from the harness, and write down what came back with the hash of the build it
# came back from. That record is what the pack reads, and the pack refuses it if
# the hash it names is not the hash of the file the pack is about.
#
# The intent named on the command line below is kept, and it is not the only one
# sent: `--declared` reads the manifest of the build and sends every intent and
# deep link the probed component declares, so the record carries the app's own
# surface rather than one intent a person typed. The hand-named intent stays as
# the primary record so a reader can compare the two, and the declared pass lands
# beside it in `probe.declared`.
#
# A refusal is a red job, because the run did not happen. "The component refused
# the caller" is a result and leaves the job green: the record says which it was.
set -uo pipefail

: "${SAMPLE_APK:?SAMPLE_APK is not set}"
: "${HARNESS_APK:?HARNESS_APK is not set}"
: "${SAMPLE_PACKAGE:=com.northwind.tickets}"
: "${SAMPLE_COMPONENT:=.share.ShareReceiverActivity}"
OUT=${SAMPLE_RUN_OUT:-${RUNNER_TEMP:-/tmp}/proof-pack-sample-run}
# The name the workflow uploads this directory as. A capture in the record points
# at it rather than carrying the picture, so the two must be the same string.
SCREENS_ARTIFACT=${SCREENS_ARTIFACT:-proof-pack-sample-run}
mkdir -p "$OUT"

# Installed here rather than by the survey: `--probe` mode sends one intent to an
# installed component and does not install anything itself, which is the right
# split (the probe should not be the thing that changes the device) but means the
# install belongs to whoever calls it.
for apk in "$SAMPLE_APK" "$HARNESS_APK"; do
  if ! adb install -r "$apk" 2>&1 | tail -2; then
    echo "install failed: $apk" >&2
    exit 2
  fi
done

# When the artifact is deleted, from the repository's retention setting and this
# run's own creation time. A refused call prints nothing and the record says unknown;
# a guessed default would put a date in the record that nothing stands behind.
screens_expiry=$(python3 scripts/proof_pack_screens_expiry.py 2>>"$OUT/expiry.log" || true)
if [ -n "$screens_expiry" ]; then
  echo "the run artifact expires on $screens_expiry"
else
  echo "the run artifact's expiry is unknown: see expiry.log"
fi

probe_started=$(date +%s.%N)
python3 engine/mobile_intent_survey.py \
  --target "$SAMPLE_PACKAGE" \
  --apk "$SAMPLE_APK" \
  --harness-apk "$HARNESS_APK" \
  --probe "$SAMPLE_COMPONENT" \
  --probe-action android.intent.action.SEND \
  --probe-data "northwind://share" \
  --declared \
  --screens-artifact "$SCREENS_ARTIFACT" \
  ${screens_expiry:+--screens-expiry "$screens_expiry"} \
  --out "$OUT" \
  --mode offline
rc=$?
probe_seconds=$(python3 -c "import sys; print('%.3f' % (float(sys.argv[2]) - float(sys.argv[1])))" \
  "$probe_started" "$(date +%s.%N)")

# The record is written whether the probe ran or refused, so a red job leaves a
# reason behind instead of only a log nobody kept.
python3 - "$OUT" "$SAMPLE_APK" "$SAMPLE_PACKAGE" "$rc" "$probe_seconds" <<'PY'
import json, os, subprocess, sys, datetime

out, apk, package, rc = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
probe_seconds = float(sys.argv[5]) if len(sys.argv) > 5 else None
probe = {}
path = os.path.join(out, "probe.json")
if os.path.isfile(path):
    with open(path, "r", encoding="utf-8") as handle:
        probe = json.load(handle)
# The survey writes its own report whether the probe ran or refused, and a
# refusal with no reason beside it is a record nobody can act on.
survey = {}
survey_path = os.path.join(out, "survey.json")
if os.path.isfile(survey_path):
    with open(survey_path, "r", encoding="utf-8") as handle:
        survey = json.load(handle)
summary = ""
md_path = os.path.join(out, "survey.md")
if os.path.isfile(md_path):
    summary = open(md_path, "r", encoding="utf-8").read()[:4000]

def prop(name):
    try:
        return subprocess.run(["adb", "shell", "getprop", name], capture_output=True,
                              text=True, timeout=30).stdout.strip()
    except Exception:
        return ""

def sha256(path):
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()

record = {
    "format": "local-run/1",
    "case": "pp-northwind-tickets-4-2-1",
    "produced_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "source": {
        "workflow": ".github/workflows/proof-pack-sample.yml",
        "script": "scripts/proof_pack_sample_run.sh",
        "run": "%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
                                          os.environ.get("GITHUB_REPOSITORY", ""),
                                          os.environ.get("GITHUB_RUN_ID", "")),
        "commit": os.environ.get("GITHUB_SHA", ""),
    },
    "device": {
        "serial": prop("ro.serialno"),
        "api": prop("ro.build.version.sdk"),
        "abi": prop("ro.product.cpu.abilist"),
        "fingerprint": prop("ro.build.fingerprint"),
    },
    "apk": {
        "name": os.path.basename(apk),
        "sha256": sha256(apk),
        "package": package,
        "bytes": os.path.getsize(apk),
    },
    "probe": probe,
    "refusal": survey.get("refusal"),
    "survey_summary": summary,
    "probe_seconds": probe_seconds,
    "exit_code": rc,
}
with open(os.path.join(out, "observation.json"), "w", encoding="utf-8") as handle:
    json.dump(record, handle, indent=1, sort_keys=False)
    handle.write("\n")
print("observation written: outcome=%s" % (probe.get("outcome") or probe.get("refusal")))
if probe.get("refusal"):
    raise SystemExit(2)
PY
obs=$?
exit $(( rc != 0 || obs != 0 ? 2 : 0 ))

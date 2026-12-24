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
# A refusal is a red job, because the run did not happen. "The component refused
# the caller" is a result and leaves the job green: the record says which it was.
set -uo pipefail

: "${SAMPLE_APK:?SAMPLE_APK is not set}"
: "${HARNESS_APK:?HARNESS_APK is not set}"
: "${SAMPLE_PACKAGE:=com.northwind.tickets}"
: "${SAMPLE_COMPONENT:=.share.ShareReceiverActivity}"
OUT=${SAMPLE_RUN_OUT:-${RUNNER_TEMP:-/tmp}/proof-pack-sample-run}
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

# apksigner is named rather than left to PATH. The harness build script exports
# build-tools inside its own process, so a probe run from here inherits nothing and
# the certificates would come back null while the tool sat on the runner unused.
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
if [ -z "$sdk" ]; then
  for candidate in "$HOME/Android/Sdk" /usr/local/lib/android/sdk; do
    if [ -d "$candidate/build-tools" ]; then sdk=$candidate; break; fi
  done
fi
build_tools_dir=$(ls -1d "$sdk"/build-tools/* 2>/dev/null | sort -V | tail -1)
apksigner=${build_tools_dir:+$build_tools_dir/apksigner}
if [ -z "$apksigner" ] || [ ! -x "$apksigner" ]; then
  echo "no apksigner under ${sdk:-an unset SDK}: the run cannot record the certificates" >&2
  exit 3
fi
echo "apksigner: $apksigner"

# A dry run proves the capture can see; it is recorded with its kind and never
# counted. The counted run is the first one that passes, and every attempt before it
# stays in the record with its name and its reason.
if [ "${PROOF_PACK_DRY_RUN:-0}" = "1" ]; then
  dry_run_flag=--dry-run
  run_kind=dry_run
else
  dry_run_flag=
  run_kind=evidence
fi
export PROOF_PACK_RUN_KIND=$run_kind

probe_started=$(date +%s.%N)
python3 engine/mobile_intent_survey.py \
  --target "$SAMPLE_PACKAGE" \
  --apk "$SAMPLE_APK" \
  --harness-apk "$HARNESS_APK" \
  --apksigner "$apksigner" \
  $dry_run_flag \
  --probe "$SAMPLE_COMPONENT" \
  --probe-action android.intent.action.SEND \
  --probe-data "northwind://share" \
  --out "$OUT" \
  --mode offline
rc=$?
probe_seconds=$(python3 -c "import sys; print('%.3f' % (float(sys.argv[2]) - float(sys.argv[1])))" \
  "$probe_started" "$(date +%s.%N)")

# Every attempt is written down as it finishes, before anything judges it: a failed
# evidence run keeps its reason here, and a later run cannot quietly replace it.
python3 - "$OUT" "$run_kind" "$rc" <<'PYATTEMPT'
import json, os, sys, datetime
out, kind, rc = sys.argv[1], sys.argv[2], int(sys.argv[3])
probe = {}
path = os.path.join(out, "probe.json")
if os.path.isfile(path):
    with open(path, "r", encoding="utf-8") as handle:
        probe = json.load(handle)
passed = probe.get("outcome") in ("started", "started_with_result")
attempt = {
    "kind": kind,
    "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "run": "%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
                                      os.environ.get("GITHUB_REPOSITORY", ""),
                                      os.environ.get("GITHUB_RUN_ID", "")),
    "exit_code": rc,
    "outcome": "pass" if passed else "fail",
    "reason": None if passed else (probe.get("outcome")
                                   or (probe.get("refusal") or {}).get("class")
                                   or "no outcome recorded"),
}
with open(os.path.join(out, "attempts.jsonl"), "a", encoding="utf-8") as handle:
    handle.write(json.dumps(attempt) + "\n")
PYATTEMPT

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
attempts = []
attempts_path = os.path.join(out, "attempts.jsonl")
if os.path.isfile(attempts_path):
    with open(attempts_path, "r", encoding="utf-8") as handle:
        attempts = [json.loads(line) for line in handle if line.strip()]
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
    "kind": os.environ.get("PROOF_PACK_RUN_KIND", "evidence"),
    "counted": os.environ.get("PROOF_PACK_RUN_KIND", "evidence") == "evidence",
    "attempts": attempts,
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

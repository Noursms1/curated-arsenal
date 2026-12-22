#!/usr/bin/env bash
# Runs on the runner after the emulator has booted, from the grab-intent-survey job
# in .github/workflows/android-emulator.yml. A file rather than inline YAML because
# the emulator action runs its `script:` one line at a time with `sh -c`.
#
# The whole run - install, network cut, component list, one intent per component,
# stop on crash, ranking, evidence files - is engine/mobile_intent_survey.py. This
# script only sets the paths and turns a refusal into the right exit code: a
# refusal means the test did not run (red job), while "nothing is exported" is a
# result and leaves the job green.
set -uo pipefail

: "${GRAB_PACKAGE:?GRAB_PACKAGE is not set}"
: "${GRAB_APK:?GRAB_APK is not set}"
: "${HARNESS_APK:?HARNESS_APK is not set}"
OUT=${GRAB_SURVEY_OUT:-${RUNNER_TEMP:-/tmp}/grab-intent-survey}
mkdir -p "$OUT"

# First the question of who can see what: one intent whose marker lives only in an
# extra, sent while the shell's own log tags are raised, then read back through
# every view the shell can see and the harness cannot. Its answer decides how the
# survey's trace is read, and it is reverted before the survey starts.
python3 engine/mobile_intent_survey.py \
  --target "$GRAB_PACKAGE" \
  --out "$OUT" \
  --observer-probe || echo "::warning title=observer probe::the probe did not conclude"

python3 engine/mobile_intent_survey.py \
  --target "$GRAB_PACKAGE" \
  --apk "$GRAB_APK" \
  --harness-apk "$HARNESS_APK" \
  --out "$OUT" \
  --mode offline \
  --max-components "${MAX_COMPONENTS:-120}"
rc=$?

if [ -f "$OUT/survey.json" ]; then
  cls=$(python3 - "$OUT/survey.json" <<'PY'
import json, sys
try:
    report = json.load(open(sys.argv[1]))
except Exception:
    print("")
    raise SystemExit(0)
refusal = report.get("refusal") or {}
print(refusal.get("class", ""))
PY
)
  echo "survey.json written under $OUT (refusal class: '${cls:-none}')"
  if [ "$cls" = "no_exported_components" ]; then
    # A package with nothing exported is an answer, not a broken run: it says the
    # exported surface is not the door, which is worth reporting as such.
    echo "::notice title=survey::no exported components: the exported surface is not the door"
    exit 0
  fi
  if [ -n "$cls" ]; then
    echo "::error title=survey::the survey was refused ($cls) and produced no results"
    exit 1
  fi
fi

if [ "$rc" -ne 0 ]; then
  echo "::error title=survey::the driver exited $rc"
fi
exit "$rc"

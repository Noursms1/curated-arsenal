#!/usr/bin/env bash
# Runs on the runner after the emulator has booted, from the grab-intent-survey job
# in .github/workflows/android-emulator.yml. A file rather than inline YAML because
# the emulator action runs its `script:` one line at a time with `sh -c`.
#
# Three passes, in this order, because each answers a question the others cannot:
#
#   1. surface-all        every exported kind, in the order providers, services,
#                         activities, receivers. It stops at the first crash, which
#                         is the rule: a survey that continues past one has produced
#                         a closed finding and a bad-faith test in the same move.
#   2. surface-activities the kinds the first pass did not reach because it stopped.
#                         A second pass is not "continuing past a crash": it is a new
#                         survey that never touches the component that crashed.
#   3. observer probe     whether the shell can see a marker that lived only in an
#                         extra. It runs last because it needs the target installed,
#                         and installing is pass 1's job.
#
# A refusal in pass 1 is a red job, because the test did not run. "Nothing is
# exported" is a result and leaves the job green.
set -uo pipefail

: "${GRAB_PACKAGE:?GRAB_PACKAGE is not set}"
: "${GRAB_APK:?GRAB_APK is not set}"
: "${HARNESS_APK:?HARNESS_APK is not set}"
OUT=${GRAB_SURVEY_OUT:-${RUNNER_TEMP:-/tmp}/grab-intent-survey}
mkdir -p "$OUT"

python3 engine/mobile_intent_survey.py \
  --target "$GRAB_PACKAGE" \
  --apk "$GRAB_APK" \
  --harness-apk "$HARNESS_APK" \
  --out "$OUT/surface-all" \
  --mode offline \
  --max-components "${MAX_COMPONENTS:-120}"
rc=$?

echo "::group::second pass: the kinds the first pass did not reach"
python3 engine/mobile_intent_survey.py \
  --target "$GRAB_PACKAGE" \
  --out "$OUT/surface-activities" \
  --mode offline \
  --kinds activity,receiver \
  --max-components "${MAX_COMPONENTS:-120}" \
  || echo "::warning title=second pass::the activity pass did not conclude"
echo "::endgroup::"

echo "::group::observer probe"
python3 engine/mobile_intent_survey.py \
  --target "$GRAB_PACKAGE" \
  --out "$OUT" \
  --observer-probe || echo "::warning title=observer probe::the probe did not conclude"
echo "::endgroup::"

echo "::group::deeplink probes: one per screen value the DEX names"
bash scripts/grab_deeplink_probe.sh || echo "::warning title=deeplink probes::the series did not conclude"
echo "::endgroup::"

cls=""
if [ -f "$OUT/surface-all/survey.json" ]; then
  cls=$(python3 - "$OUT/surface-all/survey.json" <<'PY'
import json, sys
try:
    report = json.load(open(sys.argv[1]))
except Exception:
    print("")
    raise SystemExit(0)
print((report.get("refusal") or {}).get("class", ""))
PY
)
  echo "surface-all written under $OUT (refusal class: '${cls:-none}')"
fi

if [ "$cls" = "no_exported_components" ]; then
  echo "::notice title=survey::no exported components: the exported surface is not the door"
  exit 0
fi
if [ -n "$cls" ]; then
  echo "::error title=survey::the survey was refused ($cls) and produced no results"
  exit 1
fi
if [ "$rc" -ne 0 ]; then
  echo "::error title=survey::the driver exited $rc"
fi
exit "$rc"

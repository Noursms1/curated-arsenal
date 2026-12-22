#!/usr/bin/env bash
# One probe per screen value the DEX names, plus one on GrabAuthActivity as a
# non-partner caller.
#
# The boundary: every value sent here is the app's own vocabulary. The screen
# values and the query key come from the DEX analysis in
# docs/GRAB-EXPORTED-COMPONENT-EVIDENCE.md, the scheme and host from the manifest's
# own intent filters (resolved from a resource reference), and the extra key from
# the class that reads it. The one thing this script supplies is the marker, because
# the marker is what is being traced.
#
# One probe per screen value, one intent each, network cut, stop on the first crash.
set -uo pipefail

: "${GRAB_PACKAGE:?GRAB_PACKAGE is not set}"
OUT=${GRAB_SURVEY_OUT:-${RUNNER_TEMP:-/tmp}/grab-intent-survey}
DEEP="${DEEPLINK_COMPONENT:-com.grab.pax.deeplink.DeepLinkActivity}"
AUTH="${AUTH_COMPONENT:-com.grab.pax.sdk.auth.activities.GrabAuthActivity}"
# The one extra DeepLinkActivity reads, per its own code.
EXTRA_KEY="actions.fulfillment.extra.ACTION_TOKEN"

screens="ALLSUBSCRIPTIONS BOOKING EXPRESS GRABFOOD GRABPAYWIDGET HELPCENTER MESSAGECENTER ACTIVATE_PHYSICAL_CARD"

rc_all=0
for screen in $screens; do
  echo "::group::deeplink probe screenType=$screen"
  python3 engine/mobile_intent_survey.py \
    --target "$GRAB_PACKAGE" \
    --out "$OUT/probe-$screen" \
    --mode offline \
    --probe "$DEEP" \
    --probe-action android.intent.action.VIEW \
    --probe-data "grab://open?screenType=$screen" \
    --marker-in-extras "$EXTRA_KEY"
  rc=$?
  [ "$rc" -ne 0 ] && rc_all=$rc
  crashed=$(python3 - "$OUT/probe-$screen/probe.json" <<'PY'
import json, sys
try:
    record = json.load(open(sys.argv[1]))
except Exception:
    print("no")
    raise SystemExit(0)
print("yes" if record.get("outcome") == "crash" else "no")
PY
)
  echo "::endgroup::"
  if [ "$crashed" = "yes" ]; then
    echo "::warning title=deeplink probe::the target crashed on screenType=$screen; stopping the series"
    break
  fi
done

echo "::group::GrabAuthActivity, as a caller that is not a partner"
python3 engine/mobile_intent_survey.py \
  --target "$GRAB_PACKAGE" \
  --out "$OUT/probe-grabauth-nopartner" \
  --mode offline \
  --probe "$AUTH" || rc_all=$?
echo "::endgroup::"

exit "$rc_all"

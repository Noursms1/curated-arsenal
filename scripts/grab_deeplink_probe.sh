#!/usr/bin/env bash
# One probe per screen value the DEX names, in two series, plus one on GrabAuthActivity
# as a non-partner caller.
#
# The boundary: every value sent here is the app's own vocabulary. The screen values
# and the query keys come from the DEX analysis in docs/GRAB-EXPORTED-COMPONENT-EVIDENCE.md,
# the scheme and host from the manifest's own intent filters (resolved from a resource
# reference), and the extra key from the class that reads it. The one thing this
# script supplies is the marker, because the marker is what is being traced.
#
# Series A: grab://open?screenType=<value>
# Series B: grab://open?screenType=<value>&IS_INTERNAL_DEEPDROP=true
#
# The flag is the router's own internal-deep-drop marker, read from the URI by its own
# code. The two series are kept apart on purpose: the question is whether the same
# screen behaves differently when a caller sets it, and a single mixed table could not
# answer that. One probe per screen value per series, one intent each, network cut,
# and each series stops on its own first crash.
set -uo pipefail

: "${GRAB_PACKAGE:?GRAB_PACKAGE is not set}"
OUT=${GRAB_SURVEY_OUT:-${RUNNER_TEMP:-/tmp}/grab-intent-survey}
DEEP="${DEEPLINK_COMPONENT:-com.grab.pax.deeplink.DeepLinkActivity}"
AUTH="${AUTH_COMPONENT:-com.grab.pax.sdk.auth.activities.GrabAuthActivity}"
# The one extra DeepLinkActivity reads, per its own code.
EXTRA_KEY="actions.fulfillment.extra.ACTION_TOKEN"

screens="ALLSUBSCRIPTIONS BOOKING EXPRESS GRABFOOD GRABPAYWIDGET HELPCENTER MESSAGECENTER ACTIVATE_PHYSICAL_CARD"

rc_all=0
for series in "plain|" "internal|&IS_INTERNAL_DEEPDROP=true"; do
  name=${series%%|*}
  flag=${series#*|}
  for screen in $screens; do
    echo "::group::deeplink probe $name screenType=$screen"
    python3 engine/mobile_intent_survey.py \
      --target "$GRAB_PACKAGE" \
      --out "$OUT/probe-$name-$screen" \
      --mode offline \
      --probe "$DEEP" \
      --probe-action android.intent.action.VIEW \
      --probe-data "grab://open?screenType=$screen$flag" \
      --marker-in-extras "$EXTRA_KEY"
    rc=$?
    [ "$rc" -ne 0 ] && rc_all=$rc
    crashed=$(python3 - "$OUT/probe-$name-$screen/probe.json" <<'PY'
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
      echo "::warning title=deeplink probe::the target crashed on $name screenType=$screen; stopping that series"
      break
    fi
  done
done

echo "::group::GrabAuthActivity, as a caller that is not a partner"
python3 engine/mobile_intent_survey.py \
  --target "$GRAB_PACKAGE" \
  --out "$OUT/probe-grabauth-nopartner" \
  --mode offline \
  --probe "$AUTH" || rc_all=$?
echo "::endgroup::"

echo "::group::the two series compared"
python3 - "$OUT" <<'PY'
import json, os, re, sys

out = sys.argv[1]
screens = ["ALLSUBSCRIPTIONS", "BOOKING", "EXPRESS", "GRABFOOD", "GRABPAYWIDGET",
           "HELPCENTER", "MESSAGECENTER", "ACTIVATE_PHYSICAL_CARD"]


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return None


def component_of(record):
    """The component the app was on, not the dumpsys line that names it.

    The line carries a per-run ActivityRecord id, so comparing two of them
    compares two random numbers and every pair "differs". That happened, and it
    made the first comparison table useless: eight screens reported as changed
    when not one of them had moved.
    """
    text = (record or {}).get("foreground_after") or ""
    match = re.search(r"(com\.[\w.]+/[\w.$]+)", text)
    return match.group(1) if match else (text.split()[-1] if text else None)


def summarise(record):
    if not record:
        return None
    return {
        "outcome": record.get("outcome"),
        "component": component_of(record),
        "foreground": record.get("foreground_after"),
        "detail": record.get("detail"),
        "marker_hits": [hit.get("where") for hit in (record.get("marker_hits") or [])],
        "left_app": bool(record.get("foreground_after")
                         and "com.grabtaxi.passenger" not in record["foreground_after"]),
    }


rows = []
for screen in screens:
    plain = summarise(load(os.path.join(out, "probe-plain-%s" % screen, "probe.json")))
    internal = summarise(load(os.path.join(out, "probe-internal-%s" % screen, "probe.json")))
    if plain is None and internal is None:
        continue
    changed = (plain or {}).get("component") != (internal or {}).get("component") \
        or (plain or {}).get("outcome") != (internal or {}).get("outcome")
    rows.append({"screen": screen, "plain": plain, "internal": internal, "differs": changed})

report = {"rows": rows, "differing": [r["screen"] for r in rows if r["differs"]]}
with open(os.path.join(out, "deeplink-compare.json"), "w", encoding="utf-8") as handle:
    json.dump(report, handle, indent=1)
    handle.write("\n")

lines = ["", "### Deep-link probes: the flag against the same screen without it", "",
         "| screenType | without the flag | with IS_INTERNAL_DEEPDROP=true | differs |",
         "| --- | --- | --- | --- |"]
for row in rows:
    def cell(side):
        if side is None:
            return "(no probe)"
        return "%s, at `%s`" % (side.get("outcome"), side.get("component") or "?")
    lines.append("| %s | %s | %s | %s |" % (
        row["screen"], cell(row["plain"]), cell(row["internal"]),
        "**yes**" if row["differs"] else "no"))
lines.append("")
lines.append("Differing screens: %s" % (", ".join(report["differing"]) or "none"))
markdown = "\n".join(lines)
print(markdown)
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as handle:
        handle.write(markdown + "\n")
PY
echo "::endgroup::"

exit "$rc_all"

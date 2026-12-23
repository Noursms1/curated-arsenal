#!/usr/bin/env bash
# One link, sent by an unprivileged app, to answer one question: does a composed
# dynamic link make com.capital.trading take a token out of the link and start a
# login with it, with no user action in between?
#
# The link is the carrier the manifest allows. `capitaltrading.page.link` is the
# only host MainActivity claims with pathPrefix "/" on both schemes; capital.com's
# 195 https entries name their paths explicitly and /ott is not one of them. The
# inner link is the one the router matches on, because
# MessagesDeepLinksProcessor.extractDeepLink takes `new URL(url).pathname`.
#
# The token here is synthetic and belongs to no account. That is deliberate: this
# stage answers the routing question, and a token that cannot log anyone in cannot
# log anyone in if the routing works. The end-to-end question - whether a token
# minted for one account is accepted on another device - needs a real account and
# is a separate stage.
#
# Nothing leaves the device: the survey runs with --mode offline, which cuts egress
# and proves the cut before the intent is sent. So a login attempt here fails at
# the network, and the evidence is the app's own log of the path it took, not a
# server response.
set -uo pipefail

: "${TARGET_PACKAGE:?TARGET_PACKAGE is not set}"
: "${TARGET_APK:?TARGET_APK is not set}"
: "${HARNESS_APK:?HARNESS_APK is not set}"
: "${OTT_TOKEN:?OTT_TOKEN is not set}"

OUT=${CAPITAL_OTT_OUT:-${RUNNER_TEMP:-/tmp}/capital-ott}
mkdir -p "$OUT"

INNER="https://capital.com/ott?t=${OTT_TOKEN}"
CARRIER="https://capitaltrading.page.link/?link=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$INNER")&apn=${TARGET_PACKAGE}"
printf '%s\n' "$INNER" > "$OUT/inner-link.txt"
printf '%s\n' "$CARRIER" > "$OUT/carrier-link.txt"
echo "inner:   $INNER"
echo "carrier: $CARRIER"

# Both packages are installed here rather than by the survey tool: `--probe` mode
# refuses with `target_not_installed` and does not install anything, which is the
# right default for a probe and the wrong assumption for a fresh emulator. The
# install is recorded, because a probe that ran against the wrong build is worse
# than one that did not run.
ADB=${ADB:-adb}
{
  echo "== target"
  "$ADB" install -r "$TARGET_APK" 2>&1 | tail -3
  echo "== harness"
  "$ADB" install -r "$HARNESS_APK" 2>&1 | tail -3
  echo "== installed"
  "$ADB" shell pm list packages | grep -E "$(printf '%s' "$TARGET_PACKAGE" | sed 's/\./\\./g')|intentharness" || true
  echo "== target version"
  "$ADB" shell dumpsys package "$TARGET_PACKAGE" | grep -m1 -E "versionName|versionCode" || true
} | tee "$OUT/install.txt"

python3 engine/mobile_intent_survey.py \
  --target "$TARGET_PACKAGE" \
  --out "$OUT/link" \
  --mode offline \
  --probe com.capital.trading.MainActivity \
  --probe-action android.intent.action.VIEW \
  --probe-data "$CARRIER" \
  --no-marker
rc=$?

# A picture of what the app did with it. The survey only screenshots when a marker is
# sent, and this probe sends none (an extra the app does not expect is a variable the
# probe should not introduce), so the screenshot is taken here. It is the only channel
# that survives a release build: the app's JavaScript does not write to logcat, so a
# routing decision cannot be read from the log the way it can in a debug build.
"$ADB" exec-out screencap -p > "$OUT/after-link.png" 2>/dev/null || true
ls -l "$OUT/after-link.png" 2>/dev/null || echo "no screenshot taken"

# What the app said about the link it was given, in its own words. The three
# markers are the app's own log strings, read out of assets/www/main.*.js:
#   FirebaseDynamicLinks  - the provider that hands the plugin's deepLink to the router
#   processLoginDeepLink  - the startup switch that dispatches the extracted event
#   OneTimeTokenLoginACmd - the command that sends the token to the login endpoint
python3 - "$OUT/link" "$INNER" <<'PY'
import json, os, sys

out, inner = sys.argv[1], sys.argv[2]
record = {}
try:
    record = json.load(open(os.path.join(out, "probe.json"), encoding="utf-8"))
except Exception:
    pass

log = ""
for candidate in (os.path.join(out, "evidence", "logcat.txt"), os.path.join(out, "logcat.txt")):
    if os.path.exists(candidate):
        log = open(candidate, encoding="utf-8", errors="replace").read()
        break

markers = {
    "FirebaseDynamicLinks": "FirebaseDynamicLinks" in log,
    "processLoginDeepLink": "processLoginDeepLink" in log,
    "OneTimeTokenLoginACmd": "OneTimeTokenLoginACmd" in log,
    "inner_link_in_log": inner in log,
    "path_ott_in_log": "/ott" in log,
}

outcome = record.get("outcome") or "unknown"
foreground = record.get("foreground") or ""

if markers["OneTimeTokenLoginACmd"] or markers["processLoginDeepLink"]:
    verdict = "reached"
    reason = "the app logged the one-time-token login path after the link"
elif markers["FirebaseDynamicLinks"] or markers["inner_link_in_log"]:
    verdict = "cannot_determine"
    reason = ("the dynamic link was seen by the app but the router's decision is not in "
              "logcat; the probe outcome was %s" % outcome)
else:
    verdict = "cannot_determine"
    reason = ("the app's own logs are not in logcat, so the path it took cannot be read "
              "from this run; the probe outcome was %s and the foreground component was %s"
              % (outcome, foreground or "not read"))

summary = {
    "question": "does a composed dynamic link reach the one-time-token login path",
    "inner_link": inner,
    "probe_outcome": outcome,
    "foreground": foreground,
    "markers": markers,
    "verdict": verdict,
    "reason": reason,
}
with open(os.path.join(out, "summary.json"), "w", encoding="utf-8") as handle:
    json.dump(summary, handle, indent=2, sort_keys=True)
    handle.write("\n")

print()
print("verdict: %s" % verdict)
print("reason:  %s" % reason)
for name, seen in markers.items():
    print("  %-24s %s" % (name, "yes" if seen else "no"))
PY

echo "::group::summary"
cat "$OUT/summary.json" 2>/dev/null || echo "no summary written"
echo "::endgroup::"

exit "$rc"

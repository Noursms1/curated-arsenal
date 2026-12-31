#!/usr/bin/env bash
# Sign in to Google Play on a Play-capable emulator, install one package from
# Play, then pull the base and every installed split by package id.
#
# This script talks to the device over adb and to nobody else. The only network
# peers are Google's own Play services on the device. It sends nothing to the
# vendor of the package it installs: the package is downloaded by Play and read
# locally afterwards.
#
# Privacy: the runner's log is public in this repository, so this script never
# prints the account address, the password, or a raw UI dump. It prints STATE
# lines and matched labels only. Any screen it does not recognise is reported by
# its view ids, not its text.
set -uo pipefail

PKG="${PKG:-com.amazon.mShop.android.shopping}"
OUT="${PULL_DIR:-/tmp/pull}"
VERIFY_TIMEOUT_MINUTES="${VERIFY_TIMEOUT_MINUTES:-10}"
INSTALL_TIMEOUT_MINUTES="${INSTALL_TIMEOUT_MINUTES:-15}"
mkdir -p "$OUT"

state() { printf 'STATE: %s\n' "$*"; }
fail() { printf 'STATE: failed at %s\n' "$*" >&2; exit 1; }

ui_dump() {
  adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1 || return 1
  adb shell cat /sdcard/ui.xml 2>/dev/null
}

# Print the centre point of the first node whose text or content-desc matches
# the given extended regex. Nothing else from the dump is printed.
node_centre() {
  local pattern="$1" dump
  dump="$(ui_dump)" || return 1
  printf '%s' "$dump" | tr '>' '\n' | grep -E "text=\"[^\"]*(${pattern})[^\"]*\"|content-desc=\"[^\"]*(${pattern})[^\"]*\"" \
    | grep -o 'bounds="\[[0-9]*,[0-9]*\]\[[0-9]*,[0-9]*\]"' | head -1 \
    | sed -E 's/bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]"/\1 \2 \3 \4/' \
    | awk '{printf "%d %d", ($1+$3)/2, ($2+$4)/2}'
}

node_id_present() {
  local id="$1" dump
  dump="$(ui_dump)" || return 1
  printf '%s' "$dump" | grep -q "resource-id=\"[^\"]*${id}\""
}

tap_text() {
  local pattern="$1" coords
  coords="$(node_centre "$pattern")" || return 1
  [ -n "$coords" ] || return 1
  # shellcheck disable=SC2086
  adb shell input tap $coords
  return 0
}

wait_boot() {
  adb wait-for-device
  local n=0
  until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do
    n=$((n+1)); [ "$n" -gt 180 ] && fail "boot_timeout"
    sleep 2
  done
  state "boot_completed"
  adb shell settings put global window_animation_scale 0 >/dev/null 2>&1 || true
  adb shell settings put global transition_animation_scale 0 >/dev/null 2>&1 || true
  adb shell settings put global animator_duration_scale 0 >/dev/null 2>&1 || true
}

signed_in() {
  adb shell dumpsys account 2>/dev/null | grep -q 'com.google' && \
  adb shell dumpsys account 2>/dev/null | grep -qi 'Account {name='
}

do_signin() {
  state "signin_start"
  adb shell am start -a android.settings.ADD_ACCOUNT_SETTINGS >/dev/null 2>&1 || fail "add_account_intent"
  sleep 4

  # The account-type list. Tap the Google row.
  if ! tap_text 'Google'; then
    state "unhandled_screen:add_account_list"
    fail "google_row_not_found"
  fi
  state "account_type_tapped"
  sleep 6

  # Address field.
  local n=0
  until node_id_present 'identifier'; do
    n=$((n+1)); [ "$n" -gt 30 ] && { state "unhandled_screen:no_identifier_field"; fail "identifier_field_timeout"; }
    sleep 2
  done
  adb shell input tap $(node_centre 'identifier')
  sleep 1
  adb shell input text "$PLAY_EMAIL"
  state "address_entered"
  adb shell input keyevent 66
  sleep 5

  # Password field. The address is deliberately never echoed.
  n=0
  until node_id_present 'password'; do
    n=$((n+1)); [ "$n" -gt 30 ] && { state "unhandled_screen:no_password_field"; fail "password_field_timeout"; }
    sleep 2
  done
  adb shell input tap $(node_centre 'password')
  sleep 1
  # The credential is letters and digits only, so adb text injection is safe here.
  adb shell input text "$PLAY_PASSWORD"
  state "password_entered"
  adb shell input keyevent 66
  sleep 8

  # Verification. Google either prompts the account holder's phone, or asks for
  # something on this screen. Only the first can be cleared from a headless job.
  state "verification_wait_start"
  local waited=0 limit=$((VERIFY_TIMEOUT_MINUTES*60))
  while [ "$waited" -lt "$limit" ]; do
    if signed_in; then state "signed_in"; return 0; fi
    if node_id_present 'identifier' && node_id_present 'password'; then
      state "signin_rejected_back_at_password"; fail "credentials_rejected"
    fi
    if node_centre 'code|Code|verify|Verify' >/dev/null 2>&1; then
      state "on_screen_challenge_detected"; fail "on_screen_challenge_cannot_be_cleared_headless"
    fi
    sleep 10; waited=$((waited+10))
    state "verification_wait ${waited}s"
  done
  fail "verification_timeout"
}

do_install() {
  state "install_start"
  adb shell am start -a android.intent.action.VIEW -d "market://details?id=$PKG" >/dev/null 2>&1 || fail "market_intent"
  sleep 10

  # Tap the install control once it appears. Labels seen across locales.
  local n=0 tapped=0
  while [ "$n" -lt 30 ]; do
    if adb shell pm path "$PKG" 2>/dev/null | grep -q package:; then
      state "already_installed"; return 0
    fi
    if [ "$tapped" -eq 0 ] && tap_text 'Install|Update|تثبيت|تحديث'; then
      tapped=1; state "install_tapped"
    fi
    n=$((n+1)); sleep 10
    if adb shell pm path "$PKG" 2>/dev/null | grep -q package:; then
      state "install_complete"; return 0
    fi
  done
  fail "install_timeout"
}

do_profile() {
  state "profile_start"
  {
    printf 'api_level=%s\n' "$(adb shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r')"
    printf 'abilist=%s\n' "$(adb shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r')"
    printf 'density=%s\n' "$(adb shell wm density 2>/dev/null | tr -d '\r')"
    printf 'locale=%s\n' "$(adb shell getprop persist.sys.locale 2>/dev/null | tr -d '\r')"
    printf 'model=%s\n' "$(adb shell getprop ro.product.model 2>/dev/null | tr -d '\r')"
    printf 'fingerprint=%s\n' "$(adb shell getprop ro.build.fingerprint 2>/dev/null | tr -d '\r')"
    printf 'play_image=google_apis_playstore x86_64 api-level 30\n'
  } > "$OUT/device.txt"
  state "profile_recorded"
}

do_pull() {
  state "pull_start"
  local paths path name
  paths="$(adb shell pm path "$PKG" 2>/dev/null | tr -d '\r' | sed 's/^package://')"
  [ -n "$paths" ] || fail "pm_path_empty"
  printf 'STATE: pm_path_returned %s paths\n' "$(printf '%s\n' "$paths" | wc -l | tr -d ' ')"
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    name="$(basename "$path")"
    adb pull "$path" "$OUT/$name" >/dev/null 2>&1 || fail "adb_pull_$name"
    printf 'STATE: pulled %s\n' "$name"
  done <<< "$paths"

  adb shell dumpsys package "$PKG" 2>/dev/null | tr -d '\r' \
    | grep -E 'versionCode=|versionName=' | head -2 > "$OUT/version.txt" || fail "version_read"
  state "version_recorded"
}

main() {
  : "${PLAY_EMAIL:?PLAY_EMAIL is required}"
  : "${PLAY_PASSWORD:?PLAY_PASSWORD is required}"
  wait_boot
  if signed_in; then
    state "already_signed_in"
  else
    do_signin
  fi
  do_install
  do_profile
  do_pull
  state "done"
}

main "$@"

#!/usr/bin/env bash
# Web Filter — set up a phone from Linux or macOS: install the APK (if present), make it device owner
# (or device admin) and grant every permission. Windows: use setup.bat (same steps).
#
#   ./setup.sh                      device owner, installs ./WebFilter.apk if it exists
#   ./setup.sh --admin              device admin only
#   ./setup.sh --device <ID>        pick the phone (see: adb devices)
#   ./setup.sh --apk path/to.apk    install this APK first
#   ./setup.sh --no-install         only set up an app that's already installed
set -euo pipefail
cd "$(dirname "$0")"

MODE=owner
DEVICE="${ANDROID_SERIAL:-}"
APK=""
INSTALL=1
while [ $# -gt 0 ]; do
  case "$1" in
    --admin) MODE=admin ;;
    --device) DEVICE="${2:-}"; shift ;;
    --apk) APK="${2:-}"; shift ;;
    --no-install) INSTALL=0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
  shift
done
[ -z "$DEVICE" ] && [ -f .device ] && DEVICE=$(tr -d ' \r\n' < .device)
[ -z "$APK" ] && [ -f WebFilter.apk ] && APK=WebFilter.apk

# ---------- adb ----------
ADB=adb
if ! command -v adb >/dev/null 2>&1; then
  for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "$HOME/Library/Android/sdk" ./platform-tools; do
    if [ -n "$d" ] && [ -x "$d/platform-tools/adb" ]; then ADB="$d/platform-tools/adb"; break; fi
    if [ -n "$d" ] && [ -x "$d/adb" ]; then ADB="$d/adb"; break; fi
  done
fi
if ! "$ADB" version >/dev/null 2>&1; then
  echo "adb not found. Install it:  sudo apt install adb   (or Android SDK platform-tools)"; exit 1
fi

# ---------- phone ----------
if [ -z "$DEVICE" ]; then
  LIST=$("$ADB" devices | tr -d '\r' | awk 'NR>1 && $2=="device" {print $1}')
  COUNT=$(printf '%s\n' "$LIST" | grep -c . || true)
  if [ "$COUNT" = "1" ]; then
    DEVICE="$LIST"
  else
    echo "Found $COUNT phones ready. Plug in one phone with USB debugging on, or pick one:  ./setup.sh --device <ID>"
    "$ADB" devices | tail -n +2
    exit 1
  fi
fi
export ANDROID_SERIAL="$DEVICE"
if [ "$("$ADB" get-state 2>/dev/null)" != "device" ]; then
  echo "Waiting for phone $DEVICE (plug it in, turn on USB debugging, tap Allow on the phone)..."
  "$ADB" wait-for-device
fi
echo "Phone: $DEVICE"

# ---------- install ----------
if [ "$INSTALL" = "1" ] && [ -n "$APK" ]; then
  echo "Installing $APK"
  if ! "$ADB" install -r -g "$APK"; then
    echo
    echo "Install was refused. If Web Filter is already on the phone with protection on:"
    echo "  open Web Filter > enter PIN > App settings > \"Allow one install now\", then run this again."
    exit 1
  fi
fi

# ---------- set up (same steps as setup.bat) ----------
"$ADB" push tools/phone-setup.sh /data/local/tmp/wf_setup.sh >/dev/null
"$ADB" shell sh /data/local/tmp/wf_setup.sh "$MODE"
"$ADB" shell rm -f /data/local/tmp/wf_setup.sh

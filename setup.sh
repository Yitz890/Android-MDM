#!/usr/bin/env bash
# Web Filter installer for Linux: installs the WebFilter.apk that sits in the same folder as this script,
# makes it DEVICE OWNER and grants every permission, all over adb.
#
#   ./install-webfilter.sh                 install + device owner + all permissions
#   ./install-webfilter.sh --admin         device admin instead of device owner
#   ./install-webfilter.sh --device <ID>   pick the phone if more than one is plugged in (see: adb devices)
set -uo pipefail
cd "$(dirname "$0")"

PKG=com.yitz.filter
ADMIN="$PKG/.AdminReceiver"
SVC="$PKG/$PKG.GuardService"
MODE=owner
DEVICE="${ANDROID_SERIAL:-}"
APK="$(pwd)/WebFilter.apk"
INSTALL=1
while [ $# -gt 0 ]; do
  case "$1" in
    --admin) MODE=admin ;;
    --device) DEVICE="${2:-}"; shift ;;
    --no-install) INSTALL=0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
  shift
done
[ -z "$DEVICE" ] && [ -f .device ] && DEVICE=$(tr -d ' \r\n' < .device)
if [ "$INSTALL" = "1" ] && [ ! -f "$APK" ]; then
  echo "WebFilter.apk isn't in this folder ($(pwd))."
  echo "Download it:  curl -L -o WebFilter.apk https://github.com/Yitz890/Android-MDM/releases/download/MDM/WebFilter.apk"
  exit 1
fi

ok()   { echo "  [ok] $*"; }
warn() { echo "  [!]  $*"; }

# ---------------------------------------------------------------- adb
ADB=adb
if ! command -v adb >/dev/null 2>&1; then
  for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "$HOME/Library/Android/sdk" .; do
    if [ -n "$d" ] && [ -x "$d/platform-tools/adb" ]; then ADB="$d/platform-tools/adb"; break; fi
  done
fi
if ! "$ADB" version >/dev/null 2>&1; then
  echo "adb not found. Install it:  sudo apt install adb   (macOS: brew install android-platform-tools)"
  exit 1
fi
"$ADB" start-server >/dev/null 2>&1

# ---------------------------------------------------------------- phone
if [ -z "$DEVICE" ]; then
  LIST=$("$ADB" devices | tr -d '\r' | awk 'NR>1 && $2=="device" {print $1}')
  COUNT=$(printf '%s\n' "$LIST" | grep -c . || true)
  if [ "$COUNT" = "1" ]; then
    DEVICE="$LIST"
  else
    echo "Found $COUNT phones ready. Plug in one phone with USB debugging on, or pick one:  ./install-webfilter.sh --device <ID>"
    "$ADB" devices | tail -n +2
    exit 1
  fi
fi
export ANDROID_SERIAL="$DEVICE"          # every adb command below talks only to this phone
if [ "$("$ADB" get-state 2>/dev/null)" != "device" ]; then
  echo "Waiting for phone $DEVICE (plug it in, turn on USB debugging, tap Allow on the phone)..."
  "$ADB" wait-for-device
fi
sh_() { "$ADB" shell "$@" 2>&1 | tr -d '\r'; }
echo "== Phone $DEVICE: $(sh_ getprop ro.product.model), Android $(sh_ getprop ro.build.version.release)"

# ---------------------------------------------------------------- install
if [ "$INSTALL" = "1" ] && [ -n "$APK" ]; then
  echo "== Installing $APK"
  if ! "$ADB" install -r -g "$APK"; then
    echo
    echo "Install was refused. If Web Filter is already on the phone with protection on:"
    echo "  open Web Filter > enter PIN > App settings > \"Allow one install now\", then run this again."
    exit 1
  fi
fi
if [ -z "$(sh_ pm path $PKG)" ]; then
  echo "Web Filter ($PKG) isn't installed on the phone. Put WebFilter.apk next to this script and run it again."
  exit 1
fi

# ---------------------------------------------------------------- permissions
echo "== Permissions"
sh_ pm grant $PKG android.permission.WRITE_SECURE_SETTINGS | grep -qi "exception\|error" \
  && warn "WRITE_SECURE_SETTINGS could not be granted" || ok "WRITE_SECURE_SETTINGS (self-repair, keeps USB debugging off)"
sh_ pm grant $PKG android.permission.POST_NOTIFICATIONS >/dev/null; ok "Notifications"
sh_ pm grant $PKG android.permission.WRITE_EXTERNAL_STORAGE >/dev/null; ok "Storage (Android 9 and older)"
sh_ appops set $PKG ACTIVATE_VPN allow >/dev/null; ok "VPN pre-approved (no pop-up)"
sh_ appops set $PKG RUN_IN_BACKGROUND allow >/dev/null
sh_ appops set $PKG RUN_ANY_IN_BACKGROUND allow >/dev/null; ok "Run in background"
sh_ appops set $PKG USE_FULL_SCREEN_INTENT allow >/dev/null
sh_ appops set $PKG REQUEST_DELETE_PACKAGES allow >/dev/null
sh_ appops set $PKG ACCESS_RESTRICTED_SETTINGS allow >/dev/null; ok "Restricted settings allowed (Android 13+)"
sh_ dumpsys deviceidle whitelist +$PKG >/dev/null; ok "Battery optimization off"

# ---------------------------------------------------------------- device owner / admin
echo "== Device owner"
is_owner() { sh_ dumpsys device_policy | grep -i -A3 "device owner" | grep -q "$PKG"; }
set_owner() { sh_ dpm set-device-owner "$ADMIN"; }

if [ "$MODE" = "admin" ]; then
  sh_ dpm set-active-admin "$ADMIN" >/dev/null; ok "Device admin"
elif is_owner; then
  ok "Already device owner"
else
  OUT=$(set_owner)
  if ! echo "$OUT" | grep -qi "success"; then
    # Android refuses while accounts exist: pause the apps that own them, set device owner, turn them back on.
    echo "  ...  Accounts are in the way: pausing their apps for a moment (nothing is deleted)"
    DUMP=$(sh_ dumpsys account)
    TYPES=$(echo "$DUMP" | grep -oE "Account \{name=[^,]*, type=[^}]*\}" | sed -E 's/.*type=//; s/\}//' | sort -u || true)
    PAUSED=""
    for T in $TYPES; do
      OWNER=$(echo "$DUMP" | grep -F "AuthenticatorDescription {type=$T}" | grep -oE "ComponentInfo\{[^/]+" | head -1 | sed 's/ComponentInfo{//' || true)
      case "$OWNER" in
        ""|android|com.android.systemui|com.android.phone|com.android.settings|$PKG)
          warn "Can't pause the owner of account type $T ($OWNER). Remove that account in Settings > Accounts." ;;
        *)
          if [[ " $PAUSED " != *" $OWNER "* ]]; then
            sh_ pm disable-user --user 0 "$OWNER" >/dev/null && PAUSED="$PAUSED $OWNER" && echo "       paused $OWNER"
          fi ;;
      esac
    done
    sleep 2
    OUT=$(set_owner)
    for P in $PAUSED; do
      sh_ pm enable "$P" >/dev/null || sh_ pm enable --user 0 "$P" >/dev/null
      echo "       turned $P back on"
    done
  fi
  if echo "$OUT" | grep -qi "success"; then
    ok "DEVICE OWNER (your accounts are all still there)"
  else
    warn "Device owner could not be set: $OUT"
    echo "       Android needs NO accounts and only ONE user. Users on this phone:"
    sh_ pm list users | sed 's/^/         /'
    sh_ dpm set-active-admin "$ADMIN" >/dev/null && ok "Device admin (instead)"
  fi
fi

# ---------------------------------------------------------------- accessibility guard
echo "== Accessibility guard"
CUR=$(sh_ settings get secure enabled_accessibility_services)
case "$CUR" in
  *"$SVC"*) ;;
  ""|null) sh_ settings put secure enabled_accessibility_services "$SVC" >/dev/null ;;
  *) sh_ settings put secure enabled_accessibility_services "$CUR:$SVC" >/dev/null ;;
esac
sh_ settings put secure accessibility_enabled 1 >/dev/null
ok "Web Filter Guard on"

sh_ am start -n $PKG/.MainActivity >/dev/null
echo
echo "Done. On the phone: set the parent PIN, pick Whitelist or Blacklist, tap Turn on protection, then Lock now."
echo "Note: once protection is on, USB debugging is kept off (switch: Device controls > Block USB debugging)."

# Android MDM — Web Filter

**A local, subscription-free web filter and parental-control MDM for Android.**
All filtering happens **on the phone**. There's no account, no cloud service, and nothing is sent to a filtering provider.

**[⬇ Download WebFilter.apk (Release 1)](https://github.com/Yitz890/Android-MDM/releases/download/MDM/WebFilter.apk)** · [Release page](https://github.com/Yitz890/Android-MDM/releases/tag/MDM)

- **App:** Web Filter (`com.yitz.filter`)
- **Works on:** Android 6.0+ and every CPU type (ARM, ARM64, x86, x86-64, RISC‑V), touch or D‑pad/flip phones
- **Author:** [yitz890](https://github.com/Yitz890)

---

## Quick start

You need a computer with **adb**, a USB cable, and the phone with **USB debugging** on. To turn it on: Settings › About phone › tap *Build number* 7 times, then Settings › System › Developer options › USB debugging. Plug the phone in and tap **Allow** on the phone.

The setup script installs the app, makes it the **device owner** (strongest protection), and turns on every permission it needs.

### Linux / macOS

```bash
git clone https://github.com/Yitz890/Android-MDM.git
cd Android-MDM
curl -L -o WebFilter.apk https://github.com/Yitz890/Android-MDM/releases/download/MDM/WebFilter.apk
chmod +x setup.sh
./setup.sh
```

No adb? Ubuntu/Debian: `sudo apt install adb` · macOS: `brew install android-platform-tools`

### Windows

In **Command Prompt**:

```bat
git clone https://github.com/Yitz890/Android-MDM.git
cd Android-MDM
curl -L -o WebFilter.apk https://github.com/Yitz890/Android-MDM/releases/download/MDM/WebFilter.apk
setup.bat
```

No git? Click **Code › Download ZIP** on this page, unzip it, put `WebFilter.apk` in the folder, and double-click `setup.bat`.

No adb? Download [SDK Platform-Tools for Windows](https://developer.android.com/tools/releases/platform-tools) and unzip it into the same folder, so you have a `platform-tools` folder next to `setup.bat`.

### Then, on the phone

1. Create a **parent PIN** (6–12 digits).
2. Pick **Whitelist** (only allowed sites open) or **Blacklist** (everything except blocked sites).
3. Tap **Turn on protection**, then **Lock now**.
4. Optional: **Block page certificate**, so the block page also shows on `https://` sites.

---

## Setup script options

Both `setup.sh` (Linux/macOS) and `setup.bat` (Windows) take the same options, and run the **same steps on the phone** (`tools/phone-setup.sh`).

| Option | What it does |
|---|---|
| *(none)* | Install `WebFilter.apk` if it's in the folder, make **device owner**, set everything up |
| `--admin` | Use device admin instead of device owner |
| `--device <ID>` | Pick the phone when more than one is plugged in (see `adb devices`) |
| `--apk <file>` | Install a different APK file |
| `--no-install` | Only set up an app that's already installed |

What it sets up:
- device owner (or admin)
- the accessibility guard
- VPN pre-approved (no pop-up)
- battery optimization off
- secure-settings permission (for self-repair)
- notifications and storage

**Which phone?** The script uses `--device <id>` if you give one. Otherwise it uses `ANDROID_SERIAL`, then a local `.device` file (one line with the phone's ID), then the only phone plugged in.

### Device owner and accounts

Android only allows device owner when **no accounts** are signed in and the phone has **one user**. The script handles accounts for you: it **pauses the apps that own the accounts for a moment**, sets device owner, and turns them straight back on. **Nothing is deleted.** If something still blocks it, the script tells you what to remove and uses device admin instead.

Check it worked:

```bash
adb shell dumpsys device_policy | grep -A2 "Device Owner"   # should show com.yitz.filter
```

---

## Features

### Web filtering
- **Whitelist or Blacklist mode.** In Whitelist mode only allowed sites open; in Blacklist mode everything opens except blocked sites and blocked words.
- **Exact matching:** allowing `google.com` doesn't open `mail.google.com`. Use `*.example.com` for every subdomain. Blocked sites always include their subdomains.
- **SafeSearch** forced on Google, YouTube (Restricted Mode), Bing and DuckDuckGo.
- **Encrypted-DNS blocking:** DoH/DoT providers and ~70 public DNS resolver IPs are trapped, so apps can't skip the filter with their own DNS.
- **In-browser block page** with **Ask a parent** and **Parent: approve now**.
- **Timed access:** allow a site or app always, or for 15 min to 1 day, or a custom 1–99 minutes/hours/days.
- **Per-app internet blocking** (Android 10+), and **Bypass mode** for apps that break.
- **Public Wi‑Fi sign-in:** detects hotel or airport sign-in pages and opens a locked-down sign-in screen.
- **Pause filtering** for a set time with the PIN.

### Apps and installs
- **My Apps:** allow, block, or allow for a while.
- **New apps need approval:** apps installed while the phone is locked stay blocked until a parent OKs them.
- **PIN for every install:** app stores (Google Play, Aurora, F‑Droid…) open normally, but every Install/Update tap and every "Do you want to install this app?" screen needs the PIN. One PIN allows one install.
- **Hide blocked apps** from the launcher (device owner) and **block Google Assistant**.

### Tamper protection
- **Blocked even while a parent is unlocked:** turning off the accessibility guard or device admin, disconnecting or replacing the VPN (the VPN screen itself still opens), and USB debugging (Developer options still opens; a switch allows it).
- **Blocked while locked:**
  - Web Filter's App info, notifications, permissions and battery settings
  - safe mode, factory reset and reset options
  - new users, guests, work profiles and app clones
  - Private DNS, date & time, certificate settings
  - uninstalling Web Filter
- **Fail-closed:** if the protection is switched off anyway, every site is blocked and a lock screen covers apps. Calls and texts still work.
- **Self-repair and watchdogs:** turns its own guard back on, keeps USB debugging off, and restarts itself. Checks run every few seconds, every minute and every 15 minutes.
- **Works in any language:** Settings screens are recognised by Android's own built-in text.

### Device owner extras
With device owner, Android itself enforces:
- always-on VPN and no uninstall
- no safe mode or factory reset
- no new users, profiles or clones
- no force stop or clear data
- installs blocked until the PIN is entered
- blocked apps suspended

Optional **device controls:** camera, adding accounts, uninstalling apps, Wi‑Fi, Bluetooth, USB file transfer, SD cards, hotspot, Bluetooth sharing.

### Parent PIN
- 6–12 digits, and easy PINs (`111111`, `123456`…) are refused.
- Stored as a PBKDF2 hash (60,000 rounds, salted).
- Wrong guesses lock it out for longer each time.
- Unlocking lasts 10 minutes and ends when the screen turns off.
- Web Filter's screens can't be screenshotted, and they ignore taps while another app draws over them.

---

## Updating

Once protection is on, USB debugging and installs are blocked, so:

1. Download the new `WebFilter.apk` from [Releases](https://github.com/Yitz890/Android-MDM/releases).
2. Open Web Filter, enter the PIN, tap **Allow one install now**, and switch off **Block USB debugging** (in Device controls).
3. Turn on USB debugging.
4. Run `./setup.sh` (or `setup.bat`).
5. Switch **Block USB debugging** back on.

> Updates only install over an APK signed with the **same key**. The release APKs are all signed with the same key. If you build your own APK, uninstall the release version first (see **Removing**).

## Removing

Open Web Filter, enter the PIN, then tap **Uninstall Web Filter**. This clears device owner and device admin, restores everything, then uninstalls. With device owner, `adb uninstall` won't work.

---

## Build from source (Linux / macOS)

You need:
- Android SDK: `build-tools` and a platform `android-30` or newer
- JDK 11+
- `adb`

The project has no Gradle, no libraries and no other apps.

```bash
sdkmanager "build-tools;34.0.0" "platforms;android-34" "platform-tools"   # if needed
export ANDROID_HOME=$HOME/Android/Sdk

./build.sh            # build WebFilter.apk, then run setup.sh
./build.sh --build    # only build WebFilter.apk
```

`build.sh` creates a signing key the first time (`filter.keystore` + `filter.keystore.pass`). **Never commit them**; they're in `.gitignore`. Anyone with both files could sign a fake update.

---

## Repository layout

| Path | What it is |
|---|---|
| `src/com/yitz/filter/` | All Java source (no libraries) |
| `res/` | Strings, icon, accessibility and device-admin config |
| `AndroidManifest.xml` | App manifest |
| `setup.sh` / `setup.bat` | Set up a phone from Linux/macOS / Windows |
| `tools/phone-setup.sh` | The setup steps that run on the phone (used by both scripts) |
| `build.sh` | Build the APK (Linux/macOS), then run `setup.sh` |

## How it works

| Part | Role |
|---|---|
| **VPN** (`FilterVpnService`) | A local tunnel that carries only DNS and traffic to known public resolvers. Every lookup is checked on the phone; blocked sites are sent to the block page. |
| **Block server** (`BlockServer`) | A tiny HTTP/HTTPS server inside the tunnel that serves the block page. HTTPS uses per-site certificates from the phone's own local CA (`LocalCa`, `CertMaker`). |
| **Guard** (`GuardService`) | An accessibility service that closes protected screens, blocks apps and installs, shows the block page, and restarts the filter. The screen rules are in `ScreenRules`. |
| **Device admin / owner** (`AdminReceiver`, `Tamper`) | Uninstall protection and Android-level restrictions. |

## Feature support by Android version

| Feature | Needs |
|---|---|
| Always-on VPN and greying out blocked apps | Android 7.0+ (on 6.0, blocked apps are hidden instead) |
| Per-app internet blocking and Private DNS reset | Android 10+ |

## Known limits

- **Without device owner, safe mode is the weak spot:** safe mode turns off third-party apps. Use device owner, which blocks safe mode.
- **Hard-coded IPs:** apps that connect straight to fixed IP addresses and use their own private DNS servers can get past DNS filtering. Whitelist mode plus device owner closes most of this.
- **Certificate trust:** some apps don't trust user-installed certificates, so for blocked HTTPS sites they show a connection error instead of the block page. The site is still blocked.
- **Google Play auto-updates** also need **Allow one install now** while "PIN for every install" is on.
- **Root:** a rooted phone can bypass any app-level protection.

## Privacy

Everything stays on the phone. Rules, requests, logs and the local certificate's private key never leave the device. There are no analytics and no servers.

---

Made by **[yitz890](https://github.com/Yitz890)**.

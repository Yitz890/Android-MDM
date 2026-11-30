@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM Web Filter installer for Windows: installs the WebFilter.apk that sits in the same folder as this script,
REM makes it DEVICE OWNER and grants every permission, all over adb.
REM
REM   install-webfilter.bat                 install + device owner + all permissions
REM   install-webfilter.bat --admin         device admin instead of device owner
REM   install-webfilter.bat --device <ID>   pick the phone if more than one is plugged in (see: adb devices)

cd /d "%~dp0"

set "PKG=com.yitz.filter"
set "ADMIN=%PKG%/.AdminReceiver"
set "SVC=%PKG%/%PKG%.GuardService"
set "MODE=owner"
set "DEVICE=%ANDROID_SERIAL%"
set "APK=%CD%\WebFilter.apk"
set "INSTALL=1"

:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="--admin" (
    set "MODE=admin"
    shift
    goto :parse_args
)
if /i "%~1"=="--device" (
    set "DEVICE=%~2"
    shift
    shift
    goto :parse_args
)
if /i "%~1"=="--no-install" (
    set "INSTALL=0"
    shift
    goto :parse_args
)
echo Unknown option: %~1
exit /b 1

:args_done
if not defined DEVICE if exist ".device" (
    set /p DEVICE=<".device"
    set "DEVICE=!DEVICE: =!"
)

if "%INSTALL%"=="1" if not exist "%APK%" (
    echo WebFilter.apk isn't in this folder (%CD%^).
    echo Download it:  curl -L -o WebFilter.apk https://github.com/Yitz890/Android-MDM/releases/download/MDM/WebFilter.apk
    exit /b 1
)

REM ---------------------------------------------------------------- adb
set "ADB=adb"
where adb >nul 2>&1
if errorlevel 1 (
    set "ADB="
    for %%D in ("%ANDROID_HOME%" "%ANDROID_SDK_ROOT%" "%LOCALAPPDATA%\Android\Sdk" "%CD%") do (
        if not "%%~D"=="" if exist "%%~D\platform-tools\adb.exe" (
            set "ADB=%%~D\platform-tools\adb.exe"
            goto :adb_found
        )
    )
    if exist "%CD%\adb.exe" set "ADB=%CD%\adb.exe"
)
:adb_found
if not defined ADB (
    echo adb.exe not found. Download Android Platform Tools or install via winget:
    echo   winget install Google.PlatformTools
    exit /b 1
)
"%ADB%" version >nul 2>&1
if errorlevel 1 (
    echo adb.exe failed to run. Check your Android Platform Tools installation.
    exit /b 1
)
"%ADB%" start-server >nul 2>&1

REM ---------------------------------------------------------------- phone
if not defined DEVICE (
    set "COUNT=0"
    for /f "skip=1 tokens=1,2" %%A in ('"%ADB%" devices') do (
        if "%%B"=="device" (
            set /a COUNT+=1
            set "DEVICE=%%A"
        )
    )
    if not "!COUNT!"=="1" (
        echo Found !COUNT! phones ready. Plug in one phone with USB debugging on, or pick one:  install-webfilter.bat --device ^<ID^>
        for /f "skip=1 delims=" %%L in ('"%ADB%" devices') do echo %%L
        exit /b 1
    )
)

set "ANDROID_SERIAL=%DEVICE%"

set "STATE="
for /f "delims=" %%S in ('"%ADB%" get-state 2^>nul') do set "STATE=%%S"
if not "%STATE%"=="device" (
    echo Waiting for phone %DEVICE% (plug it in, turn on USB debugging, tap Allow on the phone^)...
    "%ADB%" wait-for-device
)

for /f "delims=" %%M in ('"%ADB%" shell getprop ro.product.model') do set "MODEL=%%M"
for /f "delims=" %%V in ('"%ADB%" shell getprop ro.build.version.release') do set "VER=%%V"
echo == Phone %DEVICE%: %MODEL%, Android %VER%

REM ---------------------------------------------------------------- install
if "%INSTALL%"=="1" if defined APK (
    echo == Installing %APK%
    "%ADB%" install -r -g "%APK%"
    if errorlevel 1 (
        echo.
        echo Install was refused. If Web Filter is already on the phone with protection on:
        echo   open Web Filter ^> enter PIN ^> App settings ^> "Allow one install now", then run this again.
        exit /b 1
    )
)

set "PKG_PATH="
for /f "delims=" %%P in ('"%ADB%" shell pm path %PKG%') do set "PKG_PATH=%%P"
if not defined PKG_PATH (
    echo Web Filter (%PKG%^) isn't installed on the phone. Put WebFilter.apk next to this script and run it again.
    exit /b 1
)

REM ---------------------------------------------------------------- permissions
echo == Permissions
set "GRANT_OUT="
for /f "delims=" %%G in ('"%ADB%" shell pm grant %PKG% android.permission.WRITE_SECURE_SETTINGS 2^>^&1') do set "GRANT_OUT=!GRANT_OUT! %%G"
echo !GRANT_OUT! | findstr /i "exception error" >nul
if not errorlevel 1 (
    echo   [!]  WRITE_SECURE_SETTINGS could not be granted
) else (
    echo   [ok] WRITE_SECURE_SETTINGS (self-repair, keeps USB debugging off^)
)

"%ADB%" shell pm grant %PKG% android.permission.POST_NOTIFICATIONS >nul 2>&1
echo   [ok] Notifications
"%ADB%" shell pm grant %PKG% android.permission.WRITE_EXTERNAL_STORAGE >nul 2>&1
echo   [ok] Storage (Android 9 and older^)
"%ADB%" shell appops set %PKG% ACTIVATE_VPN allow >nul 2>&1
echo   [ok] VPN pre-approved (no pop-up^)
"%ADB%" shell appops set %PKG% RUN_IN_BACKGROUND allow >nul 2>&1
"%ADB%" shell appops set %PKG% RUN_ANY_IN_BACKGROUND allow >nul 2>&1
echo   [ok] Run in background
"%ADB%" shell appops set %PKG% USE_FULL_SCREEN_INTENT allow >nul 2>&1
"%ADB%" shell appops set %PKG% REQUEST_DELETE_PACKAGES allow >nul 2>&1
"%ADB%" shell appops set %PKG% ACCESS_RESTRICTED_SETTINGS allow >nul 2>&1
echo   [ok] Restricted settings allowed (Android 13+^)
"%ADB%" shell dumpsys deviceidle whitelist +%PKG% >nul 2>&1
echo   [ok] Battery optimization off

REM ---------------------------------------------------------------- device owner / admin
echo == Device owner
if /i "%MODE%"=="admin" (
    "%ADB%" shell dpm set-active-admin "%ADMIN%" >nul 2>&1
    echo   [ok] Device admin
    goto :accessibility
)

set "IS_OWNER=0"
for /f "delims=" %%O in ('"%ADB%" shell dumpsys device_policy ^| findstr /i "%PKG%"') do (
    echo %%O | findstr /i "admin" >nul && set "IS_OWNER=1"
)
REM Verify specifically under Device Owner block using PowerShell for exact multi-line matching
powershell -NoProfile -Command "$d = & '%ADB%' shell dumpsys device_policy; if ($d -match '(?si)Device Owner:.*?%PKG%') { exit 0 } else { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    echo   [ok] Already device owner
    goto :accessibility
)

set "OUT="
for /f "delims=" %%O in ('"%ADB%" shell dpm set-device-owner "%ADMIN%" 2^>^&1') do set "OUT=!OUT! %%O"
echo !OUT! | findstr /i "success" >nul
if not errorlevel 1 (
    echo   [ok] DEVICE OWNER
    goto :accessibility
)

REM Android refuses while accounts exist: use PowerShell to parse dumpsys account cleanly, pause owners, set device owner, re-enable
echo   ...  Accounts are in the way: pausing their apps for a moment (nothing is deleted^)
set "PS_CMD="
set "PS_CMD=$dump = (& '%ADB%' shell dumpsys account) -join \"`n\"; "
set "PS_CMD=!PS_CMD!$types = [regex]::Matches($dump, 'Account \{name=[^,]*, type=([^}]*)\}') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique; "
set "PS_CMD=!PS_CMD!$paused = @(); "
set "PS_CMD=!PS_CMD!foreach ($t in $types) { "
set "PS_CMD=!PS_CMD!  $esc = [regex]::Escape($t); "
set "PS_CMD=!PS_CMD!  if ($dump -match \"AuthenticatorDescription \{type=$esc.*?\}.*?ComponentInfo\{([^/]+)\") { "
set "PS_CMD=!PS_CMD!    $owner = $matches[1]; "
set "PS_CMD=!PS_CMD!    if ($owner -in @('','android','com.android.systemui','com.android.phone','com.android.settings','%PKG%')) { "
set "PS_CMD=!PS_CMD!      Write-Output \"  [!]  Can't pause the owner of account type $t ($owner). Remove that account in Settings > Accounts.\" "
set "PS_CMD=!PS_CMD!    } elseif ($paused -notcontains $owner) { "
set "PS_CMD=!PS_CMD!      & '%ADB%' shell pm disable-user --user 0 $owner | Out-Null; "
set "PS_CMD=!PS_CMD!      if ($LASTEXITCODE -eq 0) { $paused += $owner; Write-Output \"       paused $owner\" } "
set "PS_CMD=!PS_CMD!    } "
set "PS_CMD=!PS_CMD!  } "
set "PS_CMD=!PS_CMD!} "
set "PS_CMD=!PS_CMD!Start-Sleep -Seconds 2; "
set "PS_CMD=!PS_CMD!$out = (& '%ADB%' shell dpm set-device-owner '%ADMIN%' 2>&1) -join ' '; "
set "PS_CMD=!PS_CMD!foreach ($p in $paused) { "
set "PS_CMD=!PS_CMD!  & '%ADB%' shell pm enable $p 2>$null | Out-Null; "
set "PS_CMD=!PS_CMD!  if ($LASTEXITCODE -ne 0) { & '%ADB%' shell pm enable --user 0 $p 2>$null | Out-Null } "
set "PS_CMD=!PS_CMD!  Write-Output \"       turned $p back on\" "
set "PS_CMD=!PS_CMD!} "
set "PS_CMD=!PS_CMD!Write-Output \"DPM_RESULT:$out\""

set "OUT="
for /f "delims=" %%L in ('powershell -NoProfile -Command "!PS_CMD!"') do (
    set "LINE=%%L"
    if "!LINE:~0,11!"=="DPM_RESULT:" (
        set "OUT=!LINE:~11!"
    ) else (
        echo !LINE!
    )
)

echo !OUT! | findstr /i "success" >nul
if not errorlevel 1 (
    echo   [ok] DEVICE OWNER (your accounts are all still there^)
) else (
    echo   [!]  Device owner could not be set: !OUT!
    echo        Android needs NO accounts and only ONE user. Users on this phone:
    for /f "delims=" %%U in ('"%ADB%" shell pm list users') do echo          %%U
    "%ADB%" shell dpm set-active-admin "%ADMIN%" >nul 2>&1
    if not errorlevel 1 echo   [ok] Device admin (instead^)
)

REM ---------------------------------------------------------------- accessibility guard
:accessibility
echo == Accessibility guard
set "CUR="
for /f "delims=" %%C in ('"%ADB%" shell settings get secure enabled_accessibility_services') do set "CUR=%%C"

echo "%CUR%" | findstr /c:"%SVC%" >nul
if errorlevel 1 (
    if "%CUR%"=="" (
        "%ADB%" shell settings put secure enabled_accessibility_services "%SVC%" >nul 2>&1
    ) else if /i "%CUR%"=="null" (
        "%ADB%" shell settings put secure enabled_accessibility_services "%SVC%" >nul 2>&1
    ) else (
        "%ADB%" shell settings put secure enabled_accessibility_services "%CUR%:%SVC%" >nul 2>&1
    )
)
"%ADB%" shell settings put secure accessibility_enabled 1 >nul 2>&1
echo   [ok] Web Filter Guard on

"%ADB%" shell am start -n %PKG%/.MainActivity >nul 2>&1
echo.
echo Done. On the phone: set the parent PIN, pick Whitelist or Blacklist, tap Turn on protection, then Lock now.
echo Note: once protection is on, USB debugging is kept off (switch: Device controls ^> Block USB debugging^).
exit /b 0

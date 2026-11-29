@echo off
setlocal EnableExtensions EnableDelayedExpansion
rem Web Filter - set up a phone from Windows: install the APK (if present), make it device owner
rem (or device admin) and grant every permission. Linux/macOS: use setup.sh (same steps).
rem
rem   setup.bat                      device owner, installs WebFilter.apk if it's next to this file
rem   setup.bat --admin              device admin only
rem   setup.bat --device ^<ID^>        pick the phone (see: adb devices)
rem   setup.bat --apk path\to.apk    install this APK first
rem   setup.bat --no-install         only set up an app that's already installed
cd /d "%~dp0"

set "MODE=owner"
set "DEVICE=%ANDROID_SERIAL%"
set "APK="
set "INSTALL=1"
:args
if "%~1"=="" goto argsdone
if /i "%~1"=="--admin" ( set "MODE=admin" & shift & goto args )
if /i "%~1"=="--device" ( set "DEVICE=%~2" & shift & shift & goto args )
if /i "%~1"=="--apk" ( set "APK=%~2" & shift & shift & goto args )
if /i "%~1"=="--no-install" ( set "INSTALL=0" & shift & goto args )
echo Unknown option: %~1
goto fail
:argsdone
if not defined DEVICE if exist ".device" set /p DEVICE=<".device"
if not defined APK if exist "WebFilter.apk" set "APK=WebFilter.apk"

rem ---------- adb ----------
set "ADB="
where adb >nul 2>&1 && set "ADB=adb"
if not defined ADB if exist "%~dp0platform-tools\adb.exe" set "ADB=%~dp0platform-tools\adb.exe"
if not defined ADB if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" set "ADB=%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe"
if not defined ADB if defined ANDROID_HOME if exist "%ANDROID_HOME%\platform-tools\adb.exe" set "ADB=%ANDROID_HOME%\platform-tools\adb.exe"
if not defined ADB (
  echo adb was not found.
  echo Download "SDK Platform-Tools for Windows" from https://developer.android.com/tools/releases/platform-tools
  echo and unzip it next to this script, so you have a platform-tools folder here.
  goto fail
)

rem ---------- phone ----------
"%ADB%" start-server >nul 2>&1
set /a COUNT=0
set "ONE="
for /f "skip=1 tokens=1,2" %%a in ('call "%ADB%" devices') do (
  if "%%b"=="device" ( set /a COUNT+=1 & set "ONE=%%a" )
)
if not defined DEVICE (
  if "!COUNT!"=="1" ( set "DEVICE=!ONE!" ) else (
    echo Found !COUNT! phones ready. Plug in one phone with USB debugging on, or run: setup.bat --device ^<ID^>
    "%ADB%" devices
    goto fail
  )
)
set "STATE="
for /f %%s in ('call "%ADB%" -s "%DEVICE%" get-state 2^>nul') do set "STATE=%%s"
if not "!STATE!"=="device" (
  echo Waiting for phone %DEVICE% - plug it in, turn on USB debugging, tap Allow on the phone...
  "%ADB%" -s "%DEVICE%" wait-for-device
)
echo Phone: %DEVICE%

rem ---------- install ----------
if "%INSTALL%"=="1" if defined APK (
  echo Installing !APK!
  "%ADB%" -s "%DEVICE%" install -r -g "!APK!"
  if errorlevel 1 (
    echo.
    echo Install was refused. If Web Filter is already on the phone with protection on:
    echo   open Web Filter ^> enter PIN ^> App settings ^> "Allow one install now", then run this again.
    goto fail
  )
)

rem ---------- set up: same steps as setup.sh ----------
"%ADB%" -s "%DEVICE%" push "tools\phone-setup.sh" /data/local/tmp/wf_setup.sh >nul
if errorlevel 1 ( echo Could not copy tools\phone-setup.sh to the phone. & goto fail )
"%ADB%" -s "%DEVICE%" shell sh /data/local/tmp/wf_setup.sh %MODE%
"%ADB%" -s "%DEVICE%" shell rm -f /data/local/tmp/wf_setup.sh
goto done

:fail
call :maybepause
exit /b 1

:done
call :maybepause
exit /b 0

:maybepause
rem Keep the window open when the script was double-clicked.
set "CL=!cmdcmdline!"
if /i not "!CL:/c =!"=="!CL!" pause
exit /b 0

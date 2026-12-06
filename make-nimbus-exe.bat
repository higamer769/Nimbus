@echo off
cd /d "%~dp0"
title Nimbus - build Nimbus.exe
echo Folder: %CD%
echo.
if not exist package.json (
  echo ERROR: package.json is not in this folder. Put this file next to package.json.
  pause
  exit /b
)
if not exist node_modules\electron\dist\electron.exe (
  echo ERROR: Electron is not installed yet. Run install-standard-electron.bat first.
  pause
  exit /b
)
set "OUT=%LOCALAPPDATA%\Programs\NimbusApp"
set "ICONARG="
if exist icon.ico set "ICONARG=--icon=icon.ico"
taskkill /f /im Nimbus.exe >nul 2>nul
echo Building Nimbus.exe into %OUT% ...
echo This takes a few minutes. Lines appearing below means it is working.
echo.
call npx --yes @electron/packager . Nimbus --platform=win32 --arch=x64 --out="%OUT%" --overwrite %ICONARG% --ignore="\.(bat|log|txt)$"
echo.
set "EXE=%OUT%\Nimbus-win32-x64\Nimbus.exe"
if not exist "%EXE%" (
  echo FAILED: Nimbus.exe was not created. Copy everything shown in this window and send it to me.
  pause
  exit /b
)
echo Creating a Nimbus shortcut on your Desktop...
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath(Desktop)+\Nimbus.lnk); $s.TargetPath=%EXE%; $s.WorkingDirectory=%OUT%\Nimbus-win32-x64; $s.Save()"
echo.
echo DONE. Nimbus.exe is here:
echo   %EXE%
echo.
echo Starting Nimbus. To pin it: right-click the Nimbus icon on the taskbar, then choose Pin to taskbar.
start "" "%EXE%"
echo.
pause

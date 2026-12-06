@echo off
cd /d "%~dp0"
title Electron Chrome - fix and run
echo Folder: %CD%
echo.
if not exist package.json (
  echo ERROR: package.json is not in this folder.
  echo Put this file in the same folder as package.json, then run it again.
  pause
  exit /b
)
where node >nul 2>nul
if errorlevel 1 (
  echo ERROR: Node.js is not installed. Install the LTS version from https://nodejs.org
  echo then restart the computer and run this file again.
  pause
  exit /b
)
echo Cleaning old install...
if exist node_modules rmdir /s /q node_modules
if exist package-lock.json del /q package-lock.json
echo.
echo Installing (this can take several minutes, please wait)...
call npm install
echo.
if not exist node_modules\electron\dist\electron.exe (
  echo Electron missing. Retrying with a mirror...
  set ELECTRON_MIRROR=https://npmmirror.com/mirrors/electron/
  call npm install electron --force
)
echo.
if exist node_modules\electron\dist\electron.exe (
  echo Starting the app...
  call npm start
) else (
  echo FAILED: electron.exe was not downloaded.
  echo Antivirus or the network may be blocking it. Take a photo of this window.
)
echo.
pause
  
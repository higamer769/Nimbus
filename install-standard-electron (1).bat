@echo off
cd /d "%~dp0"
title Nimbus - install standard Electron
echo Folder: %CD%
echo.
if not exist package.json (
  echo ERROR: package.json is not in this folder.
  echo Put this file in the same folder as package.json and run it again.
  pause
  exit /b
)
where node >/dev/null 2>nul
if errorlevel 1 (
  echo ERROR: Node.js is not installed. Install the LTS version from https://nodejs.org
  pause
  exit /b
)
echo Node version:
node -v
echo npm ignore-scripts setting ^(must be false^):
call npm config get ignore-scripts
echo.
echo Cleaning old install...
if exist node_modules rmdir /s /q node_modules
if exist package-lock.json del /q package-lock.json
echo.
echo Step 1: installing packages...
call npm install electron@latest --save-dev --ignore-scripts=false --foreground-scripts --loglevel=http
echo.
if not exist node_modules\electron\dist\electron.exe (
  echo Step 2: npm did not download the Electron program. Downloading it now ^(about 100 MB, a progress bar shows^)...
  node node_modules\electron\install.js
)
echo.
if exist node_modules\electron\dist\electron.exe (
  echo electron.exe is ready. Starting Nimbus...
  call npm start
) else (
  echo FAILED: electron.exe was not downloaded.
  echo Copy everything shown in this window and send it to me.
)
echo.
pause

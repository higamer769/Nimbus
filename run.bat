@echo off
cd /d "%~dp0"
echo Closing any old Nimbus/Electron processes...
taskkill /f /im Nimbus.exe >nul 2>nul
taskkill /f /im electron.exe >nul 2>nul
echo Folder: %CD%
if not exist app.html echo WARNING: app.html is NOT in this folder
echo Starting... close the app window when you are done testing.
call npm start > run-log.txt 2>&1
echo.
echo ---- app output ----
type run-log.txt
echo.
echo ---- last 40 lines of nimbus-debug.log (copy this and send it) ----
if exist nimbus-debug.log (powershell -NoProfile -Command "Get-Content nimbus-debug.log -Tail 40 | ForEach-Object { if ($_.Length -gt 200) { $_.Substring(0,200) } else { $_ } }") else (echo nimbus-debug.log was NOT created - this main.js is not the new one)
echo ------------------------------------------------------------------
pause

@echo off
cd /d "%~dp0"
taskkill /f /im electron.exe >nul 2>nul
set UD=%LOCALAPPDATA%\NimbusFresh
echo Starting Nimbus with a brand-new data folder: %UD%
echo (your old data is NOT touched)
echo.
set NB_SKIP=
node_modules\electron\dist\electron.exe . --user-data-dir="%UD%"
echo.
echo ===== EXIT CODE: %ERRORLEVEL% =====
echo.
echo ---- diag-log.txt (last lines) ----
powershell -NoProfile -Command "if (Test-Path diag-log.txt) { Get-Content diag-log.txt -Tail 15 } else { 'diag-log.txt not found' }"
echo.
pause

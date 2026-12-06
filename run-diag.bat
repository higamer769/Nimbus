@echo off
cd /d "%~dp0"
del diag-log.txt >nul 2>nul
echo Running Nimbus with diagnostics. Close the window if one opens, or wait for it to stop.
node_modules\electron\dist\electron.exe . --disable-gpu > diag-out.txt 2>&1
echo.
echo ===== EXIT CODE: %ERRORLEVEL% =====
echo.
echo ===== diag-log.txt =====
if exist diag-log.txt (type diag-log.txt) else (echo diag-log.txt was NOT created - the new main.js is not in this folder)
echo.
echo Take a screenshot of this window and send it.
pause

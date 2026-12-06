@echo off
cd /d "%~dp0"
echo Starting minimal webview test. A window with example.com should appear.
echo Wait 10 seconds, then close the window.
node_modules\electron\dist\electron.exe test-webview.js
echo.
echo ===== EXIT CODE: %ERRORLEVEL% =====
pause

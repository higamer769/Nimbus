@echo off
cd /d "%~dp0"
taskkill /f /im electron.exe >nul 2>nul
echo Test: Electron using DNS-over-HTTPS (bypasses Windows DNS).
echo A window opens. Wait 10 seconds, see if example.com shows, then close it.
node_modules\electron\dist\electron.exe test-webview-doh.js --user-data-dir="%TEMP%\nimbus-doh-%RANDOM%" 2>&1
echo.
echo ===== EXIT CODE: %ERRORLEVEL% =====
echo.
echo ---- Windows DNS settings (screenshot this part) ----
ipconfig /all | findstr /i "adapter DNS"
echo.
pause

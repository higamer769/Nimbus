@echo off
cd /d "%~dp0"
taskkill /f /im electron.exe >nul 2>nul
echo ---- Windows DNS check (outside Electron) ----
nslookup example.com
ping -n 2 example.com
echo.
echo ---- Test A: Electron with its own DNS resolver turned off ----
echo A window should open. Wait 10 seconds, note whether example.com shows, then close it.
node_modules\electron\dist\electron.exe test-webview.js --disable-features=AsyncDns --disable-gpu 2>&1 | findstr /i "ERR_ Failed"
echo ===== Test A done =====
echo.
echo ---- Test B: Electron ignoring any proxy ----
echo Same again: wait 10 seconds, note whether example.com shows, then close it.
node_modules\electron\dist\electron.exe test-webview.js --no-proxy-server --disable-gpu 2>&1 | findstr /i "ERR_ Failed"
echo ===== Test B done =====
echo.
echo Send me a screenshot of this window, and tell me whether the page showed in A, in B, or in neither.
pause

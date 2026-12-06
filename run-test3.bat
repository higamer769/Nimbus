@echo off
cd /d "%~dp0"
taskkill /f /im electron.exe >nul 2>nul
set UD=%TEMP%\nimbus-test-%RANDOM%
echo Using a brand-new data folder: %UD%
echo A window opens. Wait 10 seconds, note whether example.com shows, then close it.
node_modules\electron\dist\electron.exe test-webview.js --user-data-dir="%UD%" 2>&1
echo.
echo ===== EXIT CODE: %ERRORLEVEL% =====
echo.
echo ---- who owns the normal Electron data folder ----
if exist "%APPDATA%\Electron" (icacls "%APPDATA%\Electron") else (echo %APPDATA%\Electron does not exist)
echo.
echo Send a screenshot of this window, and say whether example.com showed.
pause

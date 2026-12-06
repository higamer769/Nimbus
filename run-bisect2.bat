@echo off
cd /d "%~dp0"
del bisect-results.txt >nul 2>nul
set UD=%LOCALAPPDATA%\NimbusFresh
echo Each trial changes one web-page setting and starts Nimbus.
echo If a Nimbus window STAYS open, look at it, then close it yourself.
echo.
call :try plugins
call :try popups
call :try partition
call :try "plugins,popups,partition"
echo.
echo ===================== RESULTS =====================
type bisect-results.txt
echo ===================================================
echo.
echo ---- Windows crash records for electron.exe ----
powershell -NoProfile -Command "Get-WinEvent -FilterHashtable @{LogName='Application';Id=1000} -MaxEvents 40 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'electron' } | Select-Object -First 2 | ForEach-Object { $_.TimeCreated; ($_.Message -split \"`n\" | Select-Object -First 6) }"
echo ---- end ----
echo Send a screenshot of this window.
pause
exit /b

:try
taskkill /f /im electron.exe >nul 2>nul
set NB_SKIP=%~1
echo ---- trial: %~1 ----
node_modules\electron\dist\electron.exe . --user-data-dir="%UD%"
echo %~1  -^>  exit code %ERRORLEVEL% >> bisect-results.txt
echo exit code %ERRORLEVEL%
exit /b

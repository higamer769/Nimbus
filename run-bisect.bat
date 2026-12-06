@echo off
cd /d "%~dp0"
del bisect-results.txt >nul 2>nul
echo Each trial switches off one suspect and starts Nimbus.
echo If a Nimbus window STAYS open, look at it, then close it yourself.
echo.
call :try gpu
call :try blink
call :try preload
call :try webreq
call :try ext
call :try gpu,blink,preload,webreq,ext
echo.
echo ===================== RESULTS =====================
type bisect-results.txt
echo ===================================================
echo Send a screenshot of this window.
pause
exit /b

:try
taskkill /f /im electron.exe >nul 2>nul
set NB_SKIP=%~1
echo ---- trial: skip %~1 ----
node_modules\electron\dist\electron.exe .
echo skip %~1  -^>  exit code %ERRORLEVEL% >> bisect-results.txt
echo exit code %ERRORLEVEL%
exit /b

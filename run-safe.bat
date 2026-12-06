@echo off
cd /d "%~dp0"
taskkill /f /im electron.exe >nul 2>nul
set ELECTRON_ENABLE_LOGGING=1
set ELECTRON_ENABLE_STACK_DUMPING=1
echo Starting with GPU disabled and full logging...
call node_modules\electron\dist\electron.exe . --disable-gpu --disable-gpu-compositing --enable-logging > run-safe-log.txt 2>&1
echo Exit code: %ERRORLEVEL%
echo Exit code: %ERRORLEVEL% >> run-safe-log.txt
echo.
type run-safe-log.txt
echo.
pause

@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if not errorlevel 1 (
    python scripts\dev.py %*
    exit /b %errorlevel%
)

where py >nul 2>nul
if not errorlevel 1 (
    py -3.12 scripts\dev.py %*
    exit /b %errorlevel%
)

echo Install Python 3.12 or 3.13 and Node.js 22.12+, then retry.
exit /b 1

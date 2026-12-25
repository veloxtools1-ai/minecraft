@echo off
setlocal
title Farm Engine — Local PC Fleet Control Panel
cd /d "%~dp0"

if "%ADMIN_EMAIL%"=="" set "ADMIN_EMAIL=admin@local.test"
if "%ADMIN_PASSWORD%"=="" set "ADMIN_PASSWORD=admin123"
if "%DATA_DIR%"=="" set "DATA_DIR=%~dp0local_data"
if "%PORT%"=="" set "PORT=10000"

echo ====================================================================
echo   Farm Engine — PC Local Control Panel + Self-Test Runner
echo   Admin URL:   http://127.0.0.1:%PORT%/admin
echo   Backup Keys: Alt+Shift+L  or  Click "BUILDER" title 5 times
echo   Admin Email: %ADMIN_EMAIL%
echo ====================================================================
start "" "http://127.0.0.1:%PORT%/admin"
python scripts\control_panel.py
pause

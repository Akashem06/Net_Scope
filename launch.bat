:: @file   launch.bat
::
:: @brief  Open the net_scope desktop app, building it first if needed
::
:: @date   2026-12-22
:: @author Aryan Kashem
@echo off
set "EXE=%~dp0target\release\netscope-desktop.exe"

if not exist "%EXE%" (
    echo  No release build yet, building it once. This takes a few minutes.
    pushd "%~dp0apps\desktop"
    if not exist node_modules call npm install
    call npm run tauri build
    popd
)

if exist "%EXE%" (
    start "" "%EXE%"
    exit /b 0
)

echo.
echo  Build failed, see the output above.
pause

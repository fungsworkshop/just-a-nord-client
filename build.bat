@echo off
setlocal enabledelayedexpansion

echo === nordlite build script ===

where cargo >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Rust/Cargo not found. Install from https://rustup.rs/
    exit /b 1
)

set "OUT_DIR=dist"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

if "%1"=="nightly" (
    echo [INFO] Building ultra-small release with nightly build-std...
    cargo +nightly build --release ^
        --target x86_64-pc-windows-msvc ^
        -Z build-std=std,panic_abort ^
        -Z build-std-features=panic_immediate_abort
    if errorlevel 1 exit /b 1
    copy /Y "target\x86_64-pc-windows-msvc\release\nordlite.exe" "%OUT_DIR%\nordlite.exe" >nul
) else (
    echo [INFO] Building release with stable Rust...
    cargo build --release
    if errorlevel 1 exit /b 1
    copy /Y "target\release\nordlite.exe" "%OUT_DIR%\nordlite.exe" >nul
)

if exist "deps\wireguard-nt\wireguard.dll" (
    copy /Y "deps\wireguard-nt\wireguard.dll" "%OUT_DIR%\wireguard.dll" >nul
    echo [INFO] Copied wireguard.dll to %OUT_DIR%\
) else (
    echo [WARN] deps\wireguard-nt\wireguard.dll not found!
)

for %%F in ("%OUT_DIR%\nordlite.exe") do set "SIZE=%%~zF"
echo.
echo [OK] Build complete!
echo      %OUT_DIR%\nordlite.exe  (%SIZE% bytes)
echo      %OUT_DIR%\wireguard.dll
echo.
echo Run as Administrator:
echo      %OUT_DIR%\nordlite.exe login
echo      %OUT_DIR%\nordlite.exe connect --dedicated
endlocal

@echo off
setlocal enabledelayedexpansion

echo === Just a Nord Client self-bootstrapping build script ===
echo.

set "OUT_DIR=dist"
set "RUSTUP_URL=https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe"
set "WG_ZIP_URL=https://download.wireguard.com/wireguard-nt/wireguard-nt-0.10.1.zip"
set "CARGO_BIN=%USERPROFILE%\.cargo\bin"

if exist "%CARGO_BIN%\cargo.exe" set "PATH=%CARGO_BIN%;%PATH%"

rem --- 1. Ensure Rust / Cargo is installed ---
where cargo >nul 2>nul
if errorlevel 1 (
    echo [SETUP] Rust/Cargo not found. Downloading rustup-init.exe...
    set "RUSTUP_TMP=%TEMP%\rustup-init.exe"
    call :download_file "%RUSTUP_URL%" "!RUSTUP_TMP!"
    if errorlevel 1 (
        echo [ERROR] Failed to download rustup-init.exe.
        exit /b 1
    )
    echo [SETUP] Installing Rust ^(stable, x86_64-pc-windows-msvc, minimal profile^)...
    "!RUSTUP_TMP!" -y --default-toolchain stable --default-host x86_64-pc-windows-msvc --profile minimal
    if errorlevel 1 (
        echo [ERROR] rustup-init.exe failed.
        del /q "!RUSTUP_TMP!" >nul 2>nul
        exit /b 1
    )
    del /q "!RUSTUP_TMP!" >nul 2>nul
    set "PATH=%CARGO_BIN%;%PATH%"
)

where cargo >nul 2>nul
if errorlevel 1 (
    echo [ERROR] cargo still not found after installation. Open a new terminal and retry.
    exit /b 1
)

rem --- 2. Ensure MSVC C++ Build Tools (linker) are installed ---
set "HAS_MSVC=0"
where cl >nul 2>nul && set "HAS_MSVC=1"
if "!HAS_MSVC!"=="0" (
    set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
    if exist "!VSWHERE!" (
        for /f "usebackq tokens=*" %%I in (`"!VSWHERE!" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
            if not "%%I"=="" set "HAS_MSVC=1"
        )
    )
)
if "!HAS_MSVC!"=="0" (
    echo [SETUP] MSVC C++ Build Tools not found. Installing via winget...
    where winget >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] winget not available. Please install Visual Studio Build Tools with "Desktop development with C++":
        echo         https://visualstudio.microsoft.com/visual-cpp-build-tools/
        exit /b 1
    )
    winget install --id Microsoft.VisualStudio.2022.BuildTools --accept-package-agreements --accept-source-agreements --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    if errorlevel 1 (
        echo [ERROR] Failed to install MSVC Build Tools. Please install manually and re-run build.bat.
        exit /b 1
    )
)

rem --- 3. Ensure wireguard.dll is available ---
if not exist "deps\wireguard-nt\wireguard.dll" (
    echo [SETUP] deps\wireguard-nt\wireguard.dll not found. Downloading WireGuardNT v0.10.1...
    set "WG_ZIP=%TEMP%\wireguard-nt.zip"
    set "WG_EXT=%TEMP%\wireguard-nt-extract"
    call :download_file "%WG_ZIP_URL%" "!WG_ZIP!"
    if errorlevel 1 (
        echo [ERROR] Failed to download WireGuardNT zip.
        exit /b 1
    )
    if exist "!WG_EXT!" rmdir /s /q "!WG_EXT!"
    powershell -NoProfile -Command "Expand-Archive -Path '!WG_ZIP!' -DestinationPath '!WG_EXT!' -Force"
    if errorlevel 1 (
        echo [ERROR] Failed to extract WireGuardNT zip.
        exit /b 1
    )
    if not exist "deps\wireguard-nt" mkdir "deps\wireguard-nt"
    copy /Y "!WG_EXT!\wireguard-nt\bin\amd64\wireguard.dll" "deps\wireguard-nt\wireguard.dll" >nul
    copy /Y "!WG_EXT!\wireguard-nt\include\wireguard.h" "deps\wireguard-nt\wireguard.h" >nul
    copy /Y "!WG_EXT!\wireguard-nt\LICENSE.txt" "deps\wireguard-nt\LICENSE.txt" >nul
    del /q "!WG_ZIP!" >nul 2>nul
    rmdir /s /q "!WG_EXT!" >nul 2>nul
)

rem --- 4. Build Just a Nord Client.exe ---
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

if /I "%1"=="nightly" (
    echo [SETUP] Ensuring nightly toolchain, rust-src, and Windows target...
    rustup toolchain install nightly --profile minimal
    if errorlevel 1 exit /b 1
    rustup component add rust-src --toolchain nightly
    if errorlevel 1 exit /b 1
    rustup target add x86_64-pc-windows-msvc --toolchain nightly
    if errorlevel 1 exit /b 1

    echo [BUILD] Building ultra-small release with nightly build-std...
    cargo +nightly build --release ^
        --target x86_64-pc-windows-msvc ^
        -Z build-std=std,panic_abort ^
        -Z build-std-features=panic_immediate_abort
    if errorlevel 1 exit /b 1
    copy /Y "target\x86_64-pc-windows-msvc\release\just-a-nord-client.exe" "%OUT_DIR%\Just a Nord Client.exe" >nul
) else (
    echo [BUILD] Building release with stable Rust...
    cargo build --release
    if errorlevel 1 exit /b 1
    copy /Y "target\release\just-a-nord-client.exe" "%OUT_DIR%\Just a Nord Client.exe" >nul
)

copy /Y "deps\wireguard-nt\wireguard.dll" "%OUT_DIR%\wireguard.dll" >nul
copy /Y "deps\wireguard-nt\LICENSE.txt" "%OUT_DIR%\LICENSE.txt" >nul 2>nul

for %%F in ("%OUT_DIR%\Just a Nord Client.exe") do set "SIZE=%%~zF"
echo.
echo [OK] Build complete!
echo      %OUT_DIR%\Just a Nord Client.exe   (%SIZE% bytes)
echo      %OUT_DIR%\wireguard.dll
echo.
echo Double-click or run:
echo      "%OUT_DIR%\Just a Nord Client.exe"
exit /b 0

:download_file
set "DL_URL=%~1"
set "DL_OUT=%~2"
where curl.exe >nul 2>nul
if not errorlevel 1 (
    curl.exe -fsSL -o "%DL_OUT%" "%DL_URL%"
    if not errorlevel 1 exit /b 0
)
powershell -NoProfile -Command "Invoke-WebRequest -Uri '%DL_URL%' -OutFile '%DL_OUT%' -UseBasicParsing"
exit /b %errorlevel%

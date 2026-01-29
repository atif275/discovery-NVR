@echo off
echo ========================================================================
echo Building NVR Discovery Tool
echo ========================================================================
echo.

REM Step 1: Install dependencies
echo [1/3] Installing dependencies...
pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies
    pause
    exit /b 1
)

REM Step 2: Build executable with PyInstaller
echo.
echo [2/3] Building executable...
pyinstaller NVRDiscovery.spec
if errorlevel 1 (
    echo ERROR: Failed to build executable
    pause
    exit /b 1
)

REM Step 3: Check for Npcap installer
echo.
echo Checking for Npcap installer...
if exist "dependencies\npcap-*.exe" (
    echo Npcap installer found - will be bundled with installer
) else (
    echo WARNING: Npcap installer not found in dependencies folder
    echo The installer will still be created, but Npcap won't be auto-installed
    echo Download Npcap from https://npcap.com/#download and place it in dependencies folder
    echo Expected filename: npcap-*.exe (e.g., npcap-1.79.exe)
)

REM Step 4: Create installer with Inno Setup (if installed)
echo.
echo [3/4] Creating installer...
set INNO_SETUP=C:\Users\Administrator\AppData\Local\Programs\Inno Setup 6\ISCC.exe

if exist "%INNO_SETUP%" (
    "%INNO_SETUP%" installer.iss
    if errorlevel 1 (
        echo ERROR: Failed to create installer
        pause
        exit /b 1
    )
    echo.
    echo ========================================================================
    echo SUCCESS! Installer created: installer_output\NVR_Discovery_Setup.exe
    echo ========================================================================
    echo.
    echo This installer includes:
    echo   - NVR Discovery Tool application
    echo   - Automatic Npcap installation (if bundled)
    echo   - Desktop shortcut
    echo   - Start Menu entry
    echo.
    echo Ready for distribution!
    echo ========================================================================
) else (
    echo.
    echo Inno Setup not found at: %INNO_SETUP%
    echo Executable created in dist\NVRDiscovery.exe
    echo To create installer, install Inno Setup from: https://jrsoftware.org/isdl.php
    echo Make sure to install it with default settings and restart command prompt.
    echo ========================================================================
)

echo.
pause

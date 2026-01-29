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
pyinstaller --name=NVRDiscovery --onefile --windowed --icon=jinn-labs.ico discovery_gui.py --add-data "windows_utils;windows_utils" --hidden-import=PyQt5 --hidden-import=cv2 --hidden-import=scapy --collect-all=scapy --collect-all=PyQt5
if errorlevel 1 (
    echo ERROR: Failed to build executable
    pause
    exit /b 1
)

REM Step 3: Create installer with Inno Setup (if installed)
echo.
echo [3/3] Creating installer...
if exist "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" (
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer.iss
    echo.
    echo ========================================================================
    echo SUCCESS! Installer created: installer_output\NVR_Discovery_Setup.exe
    echo ========================================================================
) else (
    echo.
    echo Inno Setup not found. Executable created in dist\NVRDiscovery.exe
    echo To create installer, install Inno Setup from: https://jrsoftware.org/isdl.php
    echo ========================================================================
)

echo.
pause

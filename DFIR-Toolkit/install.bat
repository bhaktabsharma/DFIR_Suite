@echo off
title DFIR Toolkit - Installer
color 0B
echo.
echo  =====================================================
echo   DFIR Toolkit v1.0.0 - Windows Installation
echo   Digital Forensics All-in-One Suite
echo  =====================================================
echo.

:: Check Python
echo [1/4] Checking Python installation...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  ERROR: Python not found!
    echo  Please install Python 3.10+ from https://python.org
    echo  Make sure to check "Add Python to PATH" during install.
    pause & exit /b 1
)
python --version
echo  Python OK

:: Check Node.js
echo.
echo [2/4] Checking Node.js installation...
node --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  ERROR: Node.js not found!
    echo  Please install Node.js 18+ from https://nodejs.org
    pause & exit /b 1
)
node --version
echo  Node.js OK

:: Install Python packages
echo.
echo [3/4] Installing Python backend packages...
cd /d "%~dp0"
pip install -r backend\requirements.txt --quiet
if %errorlevel% neq 0 (
    echo  WARNING: Some Python packages may have failed.
    echo  You can run manually: pip install -r backend\requirements.txt
)
echo  Python packages installed.

:: Install Electron packages
echo.
echo [4/4] Installing Electron frontend packages...
cd /d "%~dp0electron"
call npm install --quiet
if %errorlevel% neq 0 (
    echo  ERROR: npm install failed.
    pause & exit /b 1
)
echo  Electron packages installed.

:: Create runtime dirs
cd /d "%~dp0"
if not exist evidence mkdir evidence
if not exist reports  mkdir reports
if not exist logs     mkdir logs
if not exist temp     mkdir temp

echo.
echo  =====================================================
echo   Installation Complete!
echo   Run start.bat to launch DFIR Toolkit.
echo  =====================================================
echo.
pause

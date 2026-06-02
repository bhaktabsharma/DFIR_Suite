@echo off
title DFIR Toolkit
color 0B
cd /d "%~dp0"

echo  Starting DFIR Toolkit...
echo  Backend will start, then the UI will open automatically.
echo.

:: Start Electron (which will spawn Python backend internally)
cd electron
call npm start

:: If Electron exits cleanly, we're done
echo.
echo  DFIR Toolkit closed.

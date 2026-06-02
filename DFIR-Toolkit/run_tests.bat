@echo off
title DFIR Toolkit - Test Suite
cd /d "%~dp0"
echo.
echo  Running DFIR Toolkit Test Suite...
echo  =====================================
python -m pytest tests/ -v --tb=short 2>&1
echo.
echo  Done. Press any key to close.
pause >nul

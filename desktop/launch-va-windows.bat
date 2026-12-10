@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 shield_va_desktop.py) else (python shield_va_desktop.py)
if errorlevel 1 pause

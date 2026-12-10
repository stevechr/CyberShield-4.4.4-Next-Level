@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 shield_guard_desktop.py) else (python shield_guard_desktop.py)
if errorlevel 1 pause

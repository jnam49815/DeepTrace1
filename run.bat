@echo off
cd /d "%~dp0"
if not exist engine\recover.exe echo engine\recover.exe is missing. Run build.bat first. & pause & exit /b 1
where python >nul 2>nul
if errorlevel 1 goto trypy
python gui.py
goto end
:trypy
py -3 gui.py
:end
if errorlevel 1 pause

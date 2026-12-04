@echo off
rem Builds a single-file program: dist\DeepTrace.exe (no Python needed to run it).
setlocal
cd /d "%~dp0"
set NOPAUSE=1
call build.bat
if not exist engine\recover.exe goto fail

set PY=python
where python >nul 2>nul
if errorlevel 1 set PY=py -3

echo [exe] installing PyInstaller...
%PY% -m pip install --quiet --upgrade pyinstaller
if errorlevel 1 goto fail

echo [exe] packaging...
%PY% -m PyInstaller --noconfirm --clean --onefile --windowed --name DeepTrace --add-binary "engine\recover.exe;engine" gui.py
if not exist dist\DeepTrace.exe goto fail

echo.
echo [exe] OK: dist\DeepTrace.exe
pause
exit /b 0

:fail
echo.
echo [exe] FAILED - see the messages above.
pause
exit /b 1

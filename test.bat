@echo off
rem Creates test disk images with deleted files and checks that recovery is byte-identical.
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 goto trypy
python tests\run_tests.py engine\recover.exe
goto end
:trypy
py -3 tests\run_tests.py engine\recover.exe
:end
pause

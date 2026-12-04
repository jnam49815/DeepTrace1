@echo off
rem Builds engine\recover.exe with MinGW g++ or Visual Studio (cl).
setlocal
cd /d "%~dp0engine"
if exist recover.exe del recover.exe

where g++ >nul 2>nul
if errorlevel 1 goto trycl
echo [build] using g++
g++ -std=c++17 -O2 -static -o recover.exe recover.cpp
goto check

:trycl
where cl >nul 2>nul
if not errorlevel 1 goto usecl
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto nocompiler
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR goto nocompiler
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul
where cl >nul 2>nul
if errorlevel 1 goto nocompiler

:usecl
echo [build] using Visual Studio cl
cl /nologo /std:c++17 /O2 /EHsc /utf-8 /Fe:recover.exe recover.cpp
goto check

:nocompiler
echo [build] No C++ compiler found.
echo         Install Visual Studio "Desktop development with C++" or MinGW-w64 (GCC 9 or newer), then run build.bat again.
if not defined NOPAUSE pause
exit /b 1

:check
if exist recover.exe goto ok
echo [build] FAILED - see the messages above.
if not defined NOPAUSE pause
exit /b 1

:ok
echo [build] OK: engine\recover.exe
echo         Next: run test.bat to verify, then run.bat to start.
if not defined NOPAUSE pause

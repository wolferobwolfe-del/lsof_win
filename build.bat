@echo off
REM lsof for Windows - build script
REM (C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.
REM
REM   build.bat          single-file lsof.exe that uses the installed .NET 8 runtime (small)
REM   build.bat self     single-file lsof.exe with the runtime bundled (runs anywhere, ~65 MB)

setlocal
cd /d "%~dp0"

set SC=false
if /i "%1"=="self" set SC=true

dotnet publish lsof.csproj -c Release -r win-x64 --self-contained %SC% ^
  -p:PublishSingleFile=true -p:DebugType=none -o dist
if errorlevel 1 (
  echo.
  echo Build FAILED.
  exit /b 1
)

echo.
echo Built: %~dp0dist\lsof.exe
echo Copy it to a folder on your PATH and run it from an Administrator prompt.
endlocal

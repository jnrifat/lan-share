@echo off
setlocal
cd /d "%~dp0"

call build_windows.bat --no-pause
if errorlevel 1 (
  echo Executable build failed.
  pause
  exit /b 1
)

set "ISCC_PATH=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC_PATH%" set "ISCC_PATH=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC_PATH%" (
  echo Inno Setup 6 was not found. Install it, then run this file again.
  pause
  exit /b 1
)

"%ISCC_PATH%" "installer\LANShare-v3.7.1.iss"
if errorlevel 1 (
  echo Installer build failed.
  pause
  exit /b 1
)

echo.
echo Installer complete: installer\output\LAN-Share-v3.7.1-Setup.exe
pause

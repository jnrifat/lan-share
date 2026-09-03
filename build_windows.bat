@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install Python 3.10 or newer, then try again.
  if /i not "%~1"=="--no-pause" pause
  exit /b 1
)

py -m pip install -r requirements-build.txt
if errorlevel 1 (
  echo Build requirements could not be installed.
  if /i not "%~1"=="--no-pause" pause
  exit /b 1
)

py -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name LANShare-v3.7.1 ^
  --icon "assets\LANShare.ico" ^
  --version-file "version_info.txt" ^
  --add-data "static;static" ^
  lan_share.py
if errorlevel 1 (
  echo Build failed.
  if /i not "%~1"=="--no-pause" pause
  exit /b 1
)

echo.
echo Build complete: dist\LANShare-v3.7.1.exe
if /i not "%~1"=="--no-pause" pause

@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install Python 3.10 or newer, then try again.
  pause
  exit /b 1
)

py -c "import qrcode, PIL, cryptography" >nul 2>nul
if errorlevel 1 (
  echo Installing LAN Share requirements...
  py -m pip install -r requirements.txt
  if errorlevel 1 (
    echo Installation failed. Check your internet connection and try again.
    pause
    exit /b 1
  )
)

py lan_share.py
if errorlevel 1 pause

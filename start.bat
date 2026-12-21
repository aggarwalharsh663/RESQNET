@echo off
setlocal EnableExtensions

title RESQNET PoC Server
cd /d "%~dp0"

if not defined PORT set "PORT=8000"

if /I "%~1"=="fast" (
  set "RESQNET_FAST=1"
  echo [RESQNET] Fast demo timers enabled ^(accept: 20s, stale: 45s, ack: 30s^).
)

rem Detect Python launcher (py) or python in PATH
set "PY_CMD="
where py >nul 2>nul && (
  py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul && set "PY_CMD=py -3"
)
if not defined PY_CMD (
  where python >nul 2>nul && (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul && set "PY_CMD=python"
  )
)

if not defined PY_CMD (
  echo.
  echo [ERROR] Python 3.9 or newer was not found.
  echo Please install Python from https://www.python.org/downloads/
  echo and make sure "Add Python to PATH" is checked.
  echo.
  pause
  exit /b 1
)

%PY_CMD% -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo.
  echo [ERROR] Missing required dependency: cryptography
  echo Install pinned dependencies with:
  echo   %PY_CMD% -m pip install -r requirements.txt
  echo.
  pause
  exit /b 1
)

echo.
echo ============================================================
echo   RESQNET Proof of Concept
echo   URL: http://localhost:%PORT%
echo   Press Ctrl+C in this window to stop the server.
echo   Note: Synthetic data only. No real emergency dispatch.
echo ============================================================
echo.

rem Open browser shortly after server starts
start "" cmd /c "timeout /t 1 /nobreak >nul && start http://localhost:%PORT%"

%PY_CMD% server.py

echo.
echo [RESQNET] Server stopped.
pause
endlocal

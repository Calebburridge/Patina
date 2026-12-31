@echo off
setlocal
rem Finds Python 3.12 or later, then hands over to scripts\launch.py.
set "PY="
for %%P in ("py -3" "python" "python3") do if not defined PY (
  %%~P -c "import sys; sys.exit(sys.version_info < (3, 12))" >nul 2>&1 && set "PY=%%~P"
)
if not defined PY (
  echo Patina needs Python 3.12 or later. Install it with:
  echo.
  echo   winget install -e --id Python.Python.3.13
  echo.
  echo Then open a new PowerShell window and run this again.
  exit /b 1
)
rem One line on purpose: an update can replace this file while it runs, and Windows reads it line by line.
%PY% "%~dp0scripts\launch.py" %* & exit /b

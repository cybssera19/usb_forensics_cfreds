@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul || (echo Python was not found on PATH. & pause & exit /b 1)
python -c "import flask" 2>nul || (
  echo Installing Flask...
  python -m pip install --quiet Flask
)
echo.
echo RM Forensic is running locally. Close this window to stop it.
echo.
python app.py %*
pause

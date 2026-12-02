@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul || (echo Python tidak ditemukan di PATH. & pause & exit /b 1)
python -c "import flask" 2>nul || (
  echo Memasang Flask...
  python -m pip install --quiet Flask
)
echo.
echo RM Forensik berjalan lokal. Tutup jendela ini untuk menghentikannya.
echo.
python app.py %*
pause

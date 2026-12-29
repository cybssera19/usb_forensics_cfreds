@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul || (echo Python tidak ditemukan di PATH. Pasang Python dulu. & pause & exit /b 1)
python -c "import flask" 2>nul || (
  echo Memasang Flask...
  python -m pip install --quiet Flask
)
echo.
echo Unplugged berjalan di  http://127.0.0.1:5058
echo Tutup jendela ini untuk menghentikan.
echo.
start "" http://127.0.0.1:5058
python app_v3.py --port 5058 %*
pause

@echo off
setlocal EnableExtensions

rem Konsol kod sayfasini UTF-8 yap (Python UTF-8 Turkce ciktilari icin)
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"

set "SCRIPT_DIR=%~dp0"
set "MAIN_SCRIPT=%SCRIPT_DIR%src\main.py"
set "PORTABLE_PYTHON=%SCRIPT_DIR%runtime\python-win\python.exe"

if not exist "%MAIN_SCRIPT%" (
    echo [HATA] Ana program dosyasi bulunamadi: "%MAIN_SCRIPT%"
    exit /b 1
)

rem 1. Oncelik: USB icindeki tasinabilir (Embeddable) Python
if exist "%PORTABLE_PYTHON%" (
    "%PORTABLE_PYTHON%" "%MAIN_SCRIPT%" %*
    exit /b %ERRORLEVEL%
)

rem 2. Oncelik: Sistem PATH uzerindeki python komutu
python --version >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    python "%MAIN_SCRIPT%" %*
    exit /b %ERRORLEVEL%
)

rem 3. Oncelik: Windows Python Baslaticisi (py -3)
py -3 --version >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    py -3 "%MAIN_SCRIPT%" %*
    exit /b %ERRORLEVEL%
)

rem Hicbir Python 3 yorumlayicisi bulunamadiysa aciklayici mesaj goster
echo ========================================================================
echo [HATA] Calistirilabilir bir Python 3 yorumlayicisi bulunamadi!
echo ========================================================================
echo.
echo Aranan konumlar:
echo   1. Tasinabilir USB Python : "%PORTABLE_PYTHON%"
echo   2. Sistem PATH uzerinde   : python
echo   3. Windows Python Launcher: py -3
echo.
echo Cozum secenekleri:
echo   - USB bellekten kurulumsuz calistirmak icin Python 3.9+ Windows
echo     Embeddable Package (64-bit) surumunu "runtime\python-win\" klasorune
echo     cikartin (ayrintili adimlar icin README.md dosyasina bakin).
echo   - Veya bu bilgisayara https://www.python.org/downloads/ adresinden
echo     Python 3.9+ kurun ("Add Python to PATH" secenegini isaretleyin).
echo ========================================================================
exit /b 1

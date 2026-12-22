@echo off
setlocal
cd /d "%~dp0"
if exist "%~dp0runtime\python.exe" (
    "%~dp0runtime\python.exe" -s "%~dp0run.py" %*
    if errorlevel 1 (
        echo.
        echo [UYARI] NetPulse ITAM beklenmedik bir hata ile kapandi.
        pause
    )
) else (
    echo [HATA] Tasinabilir runtime klasoru bulunamadi: %~dp0runtime
    pause
    exit /b 1
)
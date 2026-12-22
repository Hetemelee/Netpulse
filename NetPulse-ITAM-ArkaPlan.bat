@echo off
setlocal
cd /d "%~dp0"
if exist "%~dp0runtime\pythonw.exe" (
    start "NetPulse ITAM" "%~dp0runtime\pythonw.exe" -s "%~dp0run.py" %*
) else (
    echo [HATA] Tasinabilir pythonw.exe bulunamadi: %~dp0runtime
    pause
    exit /b 1
)
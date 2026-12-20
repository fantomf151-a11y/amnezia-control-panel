@echo off
chcp 65001 >nul
title Обновление Amnezia Control Panel
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -InstallDir "%~dp0." -UpdateOnly -NoLaunch
if errorlevel 1 (
    echo.
    echo [ERROR] Не удалось завершить обновление.
    pause
    exit /b 1
)
echo.
echo Обновление завершено! Можете запускать ярлык "Amnezia Panel".
pause

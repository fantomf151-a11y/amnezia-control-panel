@echo off
chcp 65001 >nul
title Установка Amnezia Control Panel
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -InstallDir "%~dp0."
if errorlevel 1 (
    echo.
    echo [ERROR] Установка завершилась с ошибкой.
    pause
    exit /b 1
)

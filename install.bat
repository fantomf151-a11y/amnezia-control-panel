@echo off
chcp 65001 >nul
title Установка Amnezia Panel
cd /d "%~dp0"

echo === Установка Amnezia Panel ===

set "PYTHON_CMD="
where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
    if not errorlevel 1 set "PYTHON_CMD=py -3"
)
if not defined PYTHON_CMD (
    where python >nul 2>&1
    if not errorlevel 1 (
        python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
        if not errorlevel 1 set "PYTHON_CMD=python"
    )
)
if not defined PYTHON_CMD (
    echo.
    echo [ОШИБКА] Не найден Python 3.10 или новее!
    echo Скачайте Python с https://www.python.org/downloads/
    echo При установке обязательно поставьте галочку "Add Python to PATH".
    echo.
    pause
    exit /b 1
)

if not exist "%~dp0.venv\Scripts\python.exe" (
    echo Создаю виртуальное окружение .venv...
    %PYTHON_CMD% -m venv "%~dp0.venv"
    if errorlevel 1 (
        echo [ОШИБКА] Не удалось создать .venv
        pause
        exit /b 1
    )
)

echo Устанавливаю зависимости...
"%~dp0.venv\Scripts\python.exe" -m pip install -r "%~dp0requirements.txt"
if errorlevel 1 (
    echo [ОШИБКА] Не удалось установить зависимости из requirements.txt
    pause
    exit /b 1
)

echo Создаю ярлык на рабочем столе...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "$desktop = [Environment]::GetFolderPath('Desktop'); " ^
  "$dir = (Resolve-Path '%~dp0').Path.TrimEnd('\'); " ^
  "$sc = $ws.CreateShortcut((Join-Path $desktop 'Amnezia Panel.lnk')); " ^
  "$sc.TargetPath = Join-Path $dir '.venv\Scripts\pythonw.exe'; " ^
  "$sc.Arguments = '\"' + (Join-Path $dir 'app.py') + '\"'; " ^
  "$sc.WorkingDirectory = $dir; " ^
  "$sc.IconLocation = (Join-Path $dir 'static\app.ico') + ',0'; " ^
  "$sc.Description = 'Amnezia Panel'; " ^
  "$sc.WindowStyle = 7; " ^
  "$sc.Save()"

echo.
echo === Готово! Ярлык "Amnezia Panel" создан на рабочем столе. ===
echo.
set /p RUNNOW=Запустить панель прямо сейчас? (Y/N): 
if /i "%RUNNOW%"=="Y" (
    start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0app.py"
)

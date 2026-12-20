@echo off
cd /d "%~dp0"
if not exist "%~dp0.venv\Scripts\pythonw.exe" (
    call "%~dp0install.bat"
    exit /b %errorlevel%
)
start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0app.py"

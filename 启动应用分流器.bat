@echo off
chcp 65001 >nul
cd /d "%~dp0"
start "" pythonw "%~dp0app_gui.py"
if errorlevel 1 (
    python "%~dp0app_gui.py"
)

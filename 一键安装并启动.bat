@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 应用级 VPN 智能分流器 - 一键安装与启动

echo ==================================================
echo   应用级 VPN 智能分流器 (Windows) 一键环境检测
echo ==================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [错误] 未检测到 Python 环境！
    echo 请先前往 https://www.python.org/downloads/ 下载安装 Python 3.10 或更高版本。
    echo 安装时请务必勾选页面底部的 "Add Python to PATH"！
    echo.
    pause
    exit /b 1
)

python -c "import PIL" >nul 2>nul
if errorlevel 1 (
    echo [1/2] 正在安装图标提取依赖 Pillow ...
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [提示] Pillow 安装失败，软件仍可降级为矢量图标继续运行。
    )
) else (
    echo [1/2] 运行依赖已就绪。
)

echo [2/2] 正在桌面创建快捷方式并启动软件...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$desktop = [Environment]::GetFolderPath('Desktop'); $pyw = (Get-Command pythonw -ErrorAction SilentlyContinue).Source; if (-not $pyw) { $pyw = (Get-Command python).Source }; $ws = New-Object -ComObject WScript.Shell; $lnk = $ws.CreateShortcut((Join-Path $desktop '应用级VPN智能分流器.lnk')); $lnk.TargetPath = $pyw; $lnk.Arguments = '\"' + (Join-Path '%~dp0' 'app_gui.py') + '\"'; $lnk.WorkingDirectory = '%~dp0'; $ico = Join-Path '%~dp0' 'app_icon.ico'; if (Test-Path $ico) { $lnk.IconLocation = $ico + ',0' }; $lnk.Save()" >nul 2>nul

where pythonw >nul 2>nul
if errorlevel 1 (
    start "" python "%~dp0app_gui.py"
) else (
    start "" pythonw "%~dp0app_gui.py"
)
echo 已启动！以后可直接双击桌面上的「应用级VPN智能分流器」图标打开。
timeout /t 2 >nul

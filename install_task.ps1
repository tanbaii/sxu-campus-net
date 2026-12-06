[CmdletBinding()]
param(
    [string]$Python = "",
    [string]$TaskName = "SXU-CampusNet",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path $scriptDir "sxu_net.py"

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "已删除计划任务：$TaskName"
    return
}

if (-not (Test-Path $scriptPath)) {
    throw "找不到 $scriptPath"
}
if (-not (Test-Path (Join-Path $scriptDir "config.json"))) {
    Write-Warning "还没有 config.json，请先复制 config.example.json 并填入学号/密码。"
}

if (-not $Python) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $cmd) {
        throw "找不到 python.exe。请安装 Python 并勾选 Add Python to PATH，或用 -Python 指定路径。"
    }
    $Python = $cmd.Source
}

& $Python -c "import requests" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Python 缺少 requests 库，请先执行：`"$Python`" -m pip install requests"
}

$pythonw = Join-Path (Split-Path $Python) "pythonw.exe"
if (-not (Test-Path $pythonw)) {
    $pythonw = $Python  # 没有 pythonw 时退化为 python（会弹一个黑窗口）
}

$action = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$scriptPath`" watch" -WorkingDirectory $scriptDir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Settings $settings -Description "山西大学校园网（zportal）自动认证" -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName
Write-Host "已注册并启动计划任务：$TaskName"
Write-Host "  程序：$pythonw"
Write-Host "  参数：`"$scriptPath`" watch"
Write-Host "  查看状态：Get-ScheduledTask -TaskName $TaskName"
Write-Host "  卸载：powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Uninstall"
Write-Host "  日志：%LOCALAPPDATA%\sxu_net\sxu_net.log（没有控制台窗口）"

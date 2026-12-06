@echo off
setlocal
cd /d "%~dp0"
python sxu_net.py %*
set "status=%errorlevel%"
if not "%status%"=="0" pause
exit /b %status%

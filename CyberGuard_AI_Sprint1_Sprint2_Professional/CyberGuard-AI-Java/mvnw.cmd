@echo off
setlocal
set "WRAPPER=%~dp0tools\maven-wrapper.ps1"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%WRAPPER%" %*
exit /b %ERRORLEVEL%

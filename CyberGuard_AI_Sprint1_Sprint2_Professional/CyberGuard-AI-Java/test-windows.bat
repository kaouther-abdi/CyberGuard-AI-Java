@echo off
cd /d "%~dp0"
call "%~dp0mvnw.cmd" clean test
if errorlevel 1 pause

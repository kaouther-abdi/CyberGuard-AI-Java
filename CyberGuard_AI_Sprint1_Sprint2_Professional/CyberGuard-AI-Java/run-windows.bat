@echo off
setlocal
cd /d "%~dp0"
echo ================================================
echo CyberGuard AI - Java 21
echo ================================================
echo Step 1: Running tests...
call "%~dp0mvnw.cmd" clean test
if errorlevel 1 goto failed
echo.
echo Step 2: Starting the JavaFX desktop application...
call "%~dp0mvnw.cmd" javafx:run
if errorlevel 1 goto failed
exit /b 0
:failed
echo.
echo The command failed. Read the error above.
pause
exit /b 1

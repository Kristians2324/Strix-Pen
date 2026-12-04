@echo off
cd /d "%~dp0"
set "PATH=%USERPROFILE%\.local\bin;%PATH%"
echo Opening Strix local report viewer in your browser...
strix view
pause

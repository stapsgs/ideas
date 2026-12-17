@echo off
rem Runs collect.sh on a database host over ssh, saves the output, then builds the web page.
rem usage:  collect.bat oracle@dbhost [MINUTES] [OUTFILE]      defaults: 60 minutes, out.txt
rem Nothing is installed or written on the database host. Needs ssh (built into Windows 10 and 11);
rem Python 3.8+ is needed only for the web page.
setlocal
set "DBHOST=%~1"
set "MINUTES=%~2"
set "OUTFILE=%~3"
if "%DBHOST%"=="" goto usage
if "%MINUTES%"=="" set "MINUTES=60"
if "%OUTFILE%"=="" set "OUTFILE=out.txt"
echo(%MINUTES%| findstr /r "^[0-9][0-9]*$" >nul || goto usage
if not exist "%~dp0collect.sh" echo ERROR: collect.sh must be in the same folder as collect.bat & exit /b 2
where ssh >nul 2>nul || (echo ERROR: ssh not found. Install the Windows "OpenSSH Client" feature. & exit /b 2)

echo Reading the last %MINUTES% minutes from %DBHOST% ...
rem tr removes Windows line endings, in case git or an editor added them to collect.sh
ssh -C "%DBHOST%" "tr -d '\r' | timeout -k 10 300 bash --norc --noprofile -s -- %MINUTES%" < "%~dp0collect.sh" > "%OUTFILE%"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo WARNING: ssh or the collector ended with code %RC%
findstr /r /c:"^@@ALERTVIEWER@@[0-9]*|HOST|" "%OUTFILE%" >nul || (echo ERROR: no collector output in "%OUTFILE%" & exit /b 1)
findstr /r /c:"^@@ALERTVIEWER@@[0-9]*|END|" "%OUTFILE%" >nul || echo WARNING: the output is incomplete, the end marker is missing
echo Saved: "%OUTFILE%"

if not exist "%~dp0alertviewer.py" exit /b %RC%
set "PY="
where python >nul 2>nul && set "PY=python"
where py >nul 2>nul && set "PY=py -3"
if not defined PY echo Python not found, so no page was built. Run alertviewer.py --from-file on this file later. & exit /b %RC%
%PY% "%~dp0alertviewer.py" --from-file "%OUTFILE%"
exit /b %ERRORLEVEL%

:usage
echo usage: collect.bat oracle@dbhost [MINUTES] [OUTFILE]
echo   e.g. collect.bat oracle@db1 120 out.txt
exit /b 2

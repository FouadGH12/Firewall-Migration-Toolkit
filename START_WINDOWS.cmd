@echo off
setlocal
pushd "%~dp0" || exit /b 1
title Firewall Migration Tool
echo Firewall Migration Tool - local interface
echo Gardez cette fenetre ouverte / Keep this window open.
set "PYTHONUTF8=1"
py -3 -c "import sys; sys.exit(sys.version_info[:2] < (3, 10))" >nul 2>&1
if not errorlevel 1 goto launch
python -c "import sys; sys.exit(sys.version_info[:2] < (3, 10))" >nul 2>&1
if not errorlevel 1 goto python
echo Python 3.10 ou plus recent est requis / Python 3.10 or newer is required.
set "RC=1"
goto finish
:launch
py -3 -B app.py
set "RC=%errorlevel%"
goto finish
:python
python -B app.py
set "RC=%errorlevel%"
:finish
if not "%RC%"=="0" pause
popd
exit /b %RC%

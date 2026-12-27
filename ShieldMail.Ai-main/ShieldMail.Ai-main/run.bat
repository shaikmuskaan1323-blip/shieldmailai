@echo off
title ShieldMail.AI
pushd "%~dp0"
echo ============================================================
echo   ShieldMail.AI - Fake & Disposable Email Detection System
echo   Starting frontend and backend servers...
echo ============================================================

set PYTHON_EXE=C:\Users\murag\AppData\Local\Programs\Python\Python311\python.exe

if exist "%PYTHON_EXE%" (
    start "ShieldMail Backend" /d "%CD%" "%PYTHON_EXE%" "%CD%\backend\server.py"
    start "ShieldMail Frontend" /d "%CD%" "%PYTHON_EXE%" "%CD%\frontend\server.py"
) else (
    start "ShieldMail Backend" /d "%CD%" python "%CD%\backend\server.py"
    start "ShieldMail Frontend" /d "%CD%" python "%CD%\frontend\server.py"
)

timeout /t 2 /nobreak >nul
start "" http://localhost:8081
pause

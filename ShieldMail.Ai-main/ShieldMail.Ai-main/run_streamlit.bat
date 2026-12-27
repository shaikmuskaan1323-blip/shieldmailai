@echo off
title ShieldMail.AI Streamlit App
echo ============================================================
echo   ShieldMail.AI - Streamlit Machine Learning Dashboard
echo   Starting Streamlit on http://localhost:8501 ...
echo ============================================================

set PYTHON_EXE=C:\Users\murag\AppData\Local\Programs\Python\Python311\python.exe

if exist "%PYTHON_EXE%" (
    "%PYTHON_EXE%" -m streamlit run app.py
) else (
    streamlit run app.py
)

pause

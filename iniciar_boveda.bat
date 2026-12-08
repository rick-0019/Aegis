@echo off
title Aegis - Boveda Zero-Knowledge (Localhost)
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] No se encontro el entorno virtual .venv
    echo Ejecuta primero: python -m venv .venv ^&^& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    pause
    exit /b 1
)

echo Iniciando Aegis en http://127.0.0.1:5000 ...
echo Cierra esta ventana cuando termines para limpiar la DEK de la memoria RAM.
start "" "http://127.0.0.1:5000"
".venv\Scripts\python.exe" app.py
pause

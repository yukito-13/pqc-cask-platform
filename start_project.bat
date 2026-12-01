@echo off
title PQC-RI & CASK Architecture Platform
cd /d "%~dp0"
echo Installing backend dependencies...
pip install -r backend\requirements.txt
echo Starting FastAPI backend on http://127.0.0.1:8000 ...
start "PQC-CASK Backend" cmd /k "uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload"
timeout /t 2 >nul
start "" "http://127.0.0.1:8000"

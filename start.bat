@echo off
REM Local dev launcher (Windows). Creates a venv on first run, installs
REM dependencies, then starts the backend (which also serves the frontend).


cd "$(dirname "$0")/backend"



echo.
echo Starting Security Policy Compliance Checker on http://localhost:8888
echo Open http://localhost:8888 in your browser.
echo.
python backend/run.py

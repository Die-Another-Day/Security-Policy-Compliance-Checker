@echo off
REM Local dev launcher (Windows). Creates a venv on first run, installs
REM dependencies, then starts the backend (which also serves the frontend).

cd /d "%~dp0backend"

if not exist ".venv" (
  echo Creating virtual environment...
  python -m venv .venv
)

call .venv\Scripts\activate.bat
pip install -q -r requirements.txt

echo.
echo Starting Security Policy Compliance Checker on http://localhost:8000
echo Open http://localhost:8000 in your browser.
echo.
python run.py

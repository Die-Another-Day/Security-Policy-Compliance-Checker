#!/usr/bin/env bash
# Local dev launcher (Linux/macOS). Creates a venv on first run, installs
# dependencies, then starts the backend (which also serves the frontend).
set -e
cd "$(dirname "$0")/backend"

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install -q -r requirements.txt

echo ""
echo "Starting Security Policy Compliance Checker on http://localhost:8000"
echo "Open http://localhost:8000 in your browser."
echo ""
python run.py

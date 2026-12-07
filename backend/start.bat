@echo off
rem Starts the API using this project's virtual environment. Works from any folder.
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Virtual environment not found. Create it first:
  echo   python -m venv .venv
  echo   .venv\Scripts\pip install -r requirements.txt
  exit /b 1
)

echo API starting on http://localhost:8000  (docs: http://localhost:8000/docs)
".venv\Scripts\python.exe" -m uvicorn app.main:app --reload --port 8000

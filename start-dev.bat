@echo off
rem Opens the backend and the frontend in two separate windows.
rem Docker (Postgres + MinIO) must already be running: docker compose up -d
cd /d "%~dp0"

start "Backend API (port 8000)" cmd /k backend\start.bat
start "Frontend (port 5173)" cmd /k "cd frontend && npm run dev"

echo Backend and frontend are starting in their own windows.
echo Open http://localhost:5173 once both are ready.

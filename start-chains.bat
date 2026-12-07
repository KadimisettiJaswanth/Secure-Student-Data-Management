@echo off
rem Starts both local chains, deploys the contracts if needed and copies identities, owner
rem grants and record hashes from the database onto them.
rem
rem   start-chains.bat         persistent chains (Ganache): state is kept in chain-data\ between
rem                            restarts, so audit entries and grants survive. Use this for demos.
rem   start-chains.bat fresh   in-memory Hardhat nodes that start empty every time.
rem
rem Delete the chain-data folder to reset the persistent chains.
cd /d "%~dp0"

if /i "%1"=="fresh" (
  start "Layer 1 chain (port 8545)" cmd /k "cd contracts && npm run node:l1"
  start "Layer 2 chain (port 8546)" cmd /k "cd contracts && npm run node:l2"
) else (
  start "Layer 1 chain (port 8545, persistent)" cmd /k "cd contracts && npm run chain:l1"
  start "Layer 2 chain (port 8546, persistent)" cmd /k "cd contracts && npm run chain:l2"
)

echo Waiting for both chains to start...
timeout /t 10 /nobreak >nul

cd contracts
if /i "%1"=="fresh" (
  call npm run deploy:l1 || goto :fail
  call npm run deploy:l2 || goto :fail
) else (
  call npm run deploy-if-needed:l1 || goto :fail
  call npm run deploy-if-needed:l2 || goto :fail
)
cd ..\backend
".venv\Scripts\python.exe" -m scripts.sync_chain || goto :fail

echo.
echo Chains are ready. Keep the two chain windows open while you use the app.
goto :eof

:fail
echo.
echo Something failed. Check that both chain windows are running, then run this again.
exit /b 1

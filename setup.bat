@echo off
REM ============================================
REM NetworkVision - Windows Setup Script
REM ============================================

echo.
echo ============================================
echo   NetworkVision Setup
echo   AI-Powered Network Traffic Monitoring
echo ============================================
echo.

REM Check Python installation
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH.
    echo Please install Python 3.10+ from https://python.org
    pause
    exit /b 1
)

echo [1/5] Creating virtual environment...
if not exist "venv" (
    python -m venv venv
    echo       Virtual environment created.
) else (
    echo       Virtual environment already exists.
)

echo [2/5] Activating virtual environment...
call venv\Scripts\activate.bat

echo [3/5] Installing dependencies...
pip install -r requirements.txt --quiet

echo [4/5] Creating project directories...
if not exist "database" mkdir database
if not exist "logs" mkdir logs
if not exist "reports" mkdir reports
if not exist "models" mkdir models
if not exist "static\img" mkdir static\img

echo [5/5] Initializing database...
python -c "from backend.database import init_db; init_db(); print('       Database initialized.')"

echo.
echo ============================================
echo   Setup Complete!
echo ============================================
echo.
echo   To start NetworkVision:
echo     1. Activate venv:  venv\Scripts\activate
echo     2. Run app:        python app.py
echo     3. Open browser:   http://localhost:5000
echo.
echo   NOTE: For live packet capture, install Npcap:
echo         https://npcap.com/
echo         Without Npcap, simulation mode will be used.
echo.
pause

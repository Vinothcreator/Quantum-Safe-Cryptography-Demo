@echo off
echo ================================
echo  Quantum-Safe Cryptography Demo
echo ================================

echo Checking Python...
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python not found. Please install from https://python.org
    pause
    exit /b 1
)

echo Installing dependencies...
python -m pip install flask cryptography liboqs-python --quiet

echo Starting server...
start "" http://127.0.0.1:5000
python app.py

@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

title SpamGuard v3 - AI Message Security Platform

echo ========================================================
echo   SpamGuard v3 - Starting Platform
echo ========================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python is not available on PATH. Please install Python 3.11+ and retry.
    pause
    exit /b 1
)

if not exist "artifacts\models\spamguard_sms_pipeline_v3.joblib" (
    echo [WARN] Trained model pipeline not found.
    if exist "datasets\processed\sms_train.csv" (
        echo [INFO] Running training pipeline...
        python ml\train_and_evaluate.py
        if errorlevel 1 (
            echo [ERROR] Model training failed.
            pause
            exit /b 1
        )
    ) else (
        echo [ERROR] Missing datasets\processed\sms_train.csv and model artifact.
        echo         Run: python datasets\acquire_datasets.py
        echo         Then: python datasets\ingest_pipeline.py
        echo         Then: python ml\train_and_evaluate.py
        pause
        exit /b 1
    )
)

if /i "%~1"=="--test" (
    echo [INFO] Running test suite before startup...
    python -m pytest backend\tests\ -v
    if errorlevel 1 (
        echo [ERROR] Tests failed. Fix issues before starting server.
        pause
        exit /b 1
    )
    echo.
)

if not exist "data" mkdir "data"

echo [INFO] Starting FastAPI server at http://127.0.0.1:8000
echo [INFO] Opening SpamGuard in your default browser...
echo [INFO] Press Ctrl+C in this window to stop the server.
echo.

start "" cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8000/"
python -m uvicorn api:app --host 127.0.0.1 --port 8000

endlocal

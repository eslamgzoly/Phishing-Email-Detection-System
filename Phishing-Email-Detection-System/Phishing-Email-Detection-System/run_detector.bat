@echo off
title Phishing Email Detection System
cd /d "%~dp0"
python src\phishing_detector.py --input data\sample_emails.csv --out reports
echo.
echo Finished. Open reports\analysis_report.txt
pause

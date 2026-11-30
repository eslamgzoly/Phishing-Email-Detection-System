# Phishing Email Detection System

A beginner-friendly, explainable Python project that scans email text and flags common phishing indicators. It uses a transparent rule-based scoring system (not machine learning), making each alert easy to explain and audit.

## Features
- Scans a CSV file of email samples
- Checks for suspicious urgency, credential requests, payment pressure, mismatched sender clues, URL shorteners, IP-address links, and risky attachment extensions
- Assigns a risk score and LOW / MEDIUM / HIGH label
- Produces a CSV analysis and a readable incident report
- Includes synthetic sample emails, screenshots, and unit tests
- Uses only the Python standard library

## Quick start (Windows)
1. Install Python 3.10 or newer.
2. Extract this project folder.
3. Double-click `run_detector.bat`.
4. Open `reports/analysis_report.txt` and `reports/detection_results.csv`.

Or run from a terminal:
```bash
python src/phishing_detector.py --input data/sample_emails.csv --out reports
```

Run tests:
```bash
python -m unittest discover -s tests -v
```

## How scoring works
Each matched indicator adds points. The total is capped at 100:
- Urgent/threatening language: +15
- Password / verification / credential request: +25
- Payment / gift-card / bank-transfer pressure: +25
- Suspicious URL pattern (shortener, raw IP, or punycode): +20
- Risky attachment extension: +20
- Sender/display-name mismatch clue: +15

Labels: HIGH = 60+, MEDIUM = 30–59, LOW = 0–29.

These are heuristic rules for demonstration, not a guarantee. Real phishing detection requires layered controls, reputation data, authentication checks, sandboxing, and human review. A HIGH result means "review carefully", not "proven malicious". A LOW result does not prove an email is safe.

## Dataset and privacy
All emails in `data/sample_emails.csv` are fictional synthetic examples. Domains use reserved example domains where possible. Do not upload real emails, personal data, credentials, or confidential company messages to a public repository.

## Project structure
```text
Phishing-Email-Detection-System/
├── src/phishing_detector.py
├── data/sample_emails.csv
├── reports/analysis_report.txt
├── reports/detection_results.csv
├── screenshots/
├── tests/test_detector.py
├── run_detector.bat
├── requirements.txt
├── LICENSE
└── README.md
```

## Portfolio note
This is a learning project demonstrating Python text processing, security awareness, explainable detection logic, CSV handling, testing, and report generation. Describe it accurately as a rule-based prototype; do not present it as a production email gateway or claim it uses AI/ML.

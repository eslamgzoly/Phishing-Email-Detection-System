#!/usr/bin/env python3
"""Explainable, rule-based phishing email detector using only Python's standard library."""
import argparse
import csv
import re
from pathlib import Path

RULES = [
    ("urgency_or_threat", 15, re.compile(r"\b(urgent|immediately|within 24 hours|suspended|terminated|act now|final warning)\b", re.I)),
    ("credential_request", 25, re.compile(r"\b(password|verify your account|login credentials|sign in to restore|confirm your identity)\b", re.I)),
    ("payment_pressure", 25, re.compile(r"\b(gift card|wire transfer|bank transfer|payment overdue|pay immediately|invoice attached)\b", re.I)),
    ("url_shortener", 20, re.compile(r"https?://(?:bit\.ly|tinyurl\.com|t\.co|is\.gd)/", re.I)),
    ("ip_address_link", 20, re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?:[:/]|$)", re.I)),
    ("punycode_domain", 20, re.compile(r"https?://[^\s/]*xn--[^\s/]*", re.I)),
    ("risky_attachment", 20, re.compile(r"\b[\w.-]+\.(?:exe|scr|js|vbs|bat|cmd|iso|hta)\b", re.I)),
    ("sender_display_mismatch", 15, re.compile(r"display name.{0,30}(?:does not match|mismatch|different from).{0,50}address", re.I)),
]

def analyze_email(row):
    subject = row.get("subject", "")
    sender = row.get("sender", "")
    body = row.get("body", "")
    text = f"{subject}\n{sender}\n{body}"
    findings, score = [], 0
    for name, points, pattern in RULES:
        if pattern.search(text):
            findings.append(name)
            score += points
    score = min(score, 100)
    label = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    return {
        "email_id": row.get("email_id", ""),
        "sender": sender,
        "subject": subject,
        "risk_score": score,
        "risk_level": label,
        "indicators": "; ".join(findings) if findings else "No configured indicators matched",
    }

def load_emails(path):
    with Path(path).open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

def write_outputs(results, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / "detection_results.csv"
    fields = ["email_id", "sender", "subject", "risk_score", "risk_level", "indicators"]
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)

    counts = {level: sum(r["risk_level"] == level for r in results) for level in ("HIGH", "MEDIUM", "LOW")}
    lines = [
        "PHISHING EMAIL DETECTION - ANALYSIS REPORT",
        "=" * 48,
        f"Emails analyzed: {len(results)}",
        f"HIGH risk: {counts['HIGH']}",
        f"MEDIUM risk: {counts['MEDIUM']}",
        f"LOW risk: {counts['LOW']}",
        "",
        "DETAILED FINDINGS",
        "-" * 48,
    ]
    for r in results:
        lines += [
            f"[{r['risk_level']}] {r['email_id']} | score {r['risk_score']}/100",
            f"From: {r['sender']}",
            f"Subject: {r['subject']}",
            f"Indicators: {r['indicators']}",
            "",
        ]
    lines += [
        "IMPORTANT LIMITATION",
        "This is a rule-based educational prototype. A score is not proof of maliciousness",
        "or safety. Review messages manually and use layered email security controls.",
        "The included dataset contains fictional synthetic examples only.",
    ]
    report_path = out / "analysis_report.txt"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return csv_path, report_path

def main():
    parser = argparse.ArgumentParser(description="Analyze a CSV of email samples for phishing indicators.")
    parser.add_argument("--input", default="data/sample_emails.csv")
    parser.add_argument("--out", default="reports")
    args = parser.parse_args()
    emails = load_emails(args.input)
    results = [analyze_email(row) for row in emails]
    csv_path, report_path = write_outputs(results, args.out)
    print("PHISHING EMAIL DETECTION SYSTEM")
    print("=" * 36)
    print(f"Emails analyzed: {len(results)}")
    for level in ("HIGH", "MEDIUM", "LOW"):
        print(f"{level}: {sum(r['risk_level'] == level for r in results)}")
    print(f"\nReport: {report_path}")
    print(f"CSV:    {csv_path}")

if __name__ == "__main__":
    main()

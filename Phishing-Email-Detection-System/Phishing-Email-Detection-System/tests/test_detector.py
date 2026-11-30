import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from phishing_detector import analyze_email

class DetectorTests(unittest.TestCase):
    def test_credential_and_urgent_message_is_high(self):
        result = analyze_email({"email_id":"T1","sender":"security@example.com","subject":"URGENT","body":"Verify your account password immediately using https://bit.ly/example"})
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertIn("credential_request", result["indicators"])

    def test_clean_message_is_low(self):
        result = analyze_email({"email_id":"T2","sender":"team@example.org","subject":"Meeting notes","body":"Here are the notes from today's meeting."})
        self.assertEqual(result["risk_level"], "LOW")
        self.assertEqual(result["risk_score"], 0)

    def test_payment_pressure_is_detected(self):
        result = analyze_email({"email_id":"T3","sender":"finance@example.net","subject":"Invoice","body":"Please pay immediately by wire transfer."})
        self.assertIn("payment_pressure", result["indicators"])

if __name__ == "__main__":
    unittest.main()

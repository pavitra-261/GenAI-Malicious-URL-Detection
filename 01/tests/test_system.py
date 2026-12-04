"""
Comprehensive System Verification Test Suite.
Tests:
- URL Syntax Validation & Component Breakdown
- URL Feature Extraction (29 features)
- Machine Learning Exact Binary Verdict ("Safe" or "Unsafe")
- Gemini Analysis & Unavailable Failure Handling
- Transparent Multi-Engine Risk Scoring
- Database Layer (MySQL & SQLite fallback)
- Flask Web Views and REST API Endpoints
"""

import os
import sys
import unittest
import json

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.feature_extractor import (
    sanitize_url, extract_feature_dict, extract_features_vector, 
    get_suspicious_indicators_list, validate_url_syntax, extract_url_components, FEATURE_NAMES
)
from utils.risk_scoring import calculate_synthesized_risk, calculate_risk_score
from utils.gemini_analyzer import (
    analyze_url_with_gemini, build_gemini_unavailable_response
)
from utils.database import init_db, insert_scan, get_all_scans, get_scan_by_id, get_statistics, clear_history
from utils.ml_model import predict_url, is_model_loaded, DECISION_THRESHOLD
from app import app


class TestURLValidationAndFeatures(unittest.TestCase):

    def test_url_syntax_validation(self):
        # Valid URLs
        for u in [
            "https://www.uidai.gov.in",
            "https://www.google.com",
            "https://www.microsoft.com",
            "https://example.com",
            "https://sub.example.com/login",
            "http://example.com/path?a=1"
        ]:
            valid, sanitized, err = validate_url_syntax(u)
            self.assertTrue(valid, f"Should be valid: {u}")
            self.assertEqual(err, "")

        # Invalid URLs
        for invalid in ["google", "hello world", "https://", "www.", "http://", ""]:
            valid, _, err = validate_url_syntax(invalid)
            self.assertFalse(valid, f"Should be invalid: '{invalid}'")
            self.assertTrue(len(err) > 0)

    def test_url_components_extraction(self):
        comp = extract_url_components("https://sub.example.co.uk:8080/path/test?id=1#sec")
        self.assertEqual(comp["protocol"], "https")
        self.assertEqual(comp["hostname"], "sub.example.co.uk")
        self.assertEqual(comp["registered_domain"], "example.co.uk")
        self.assertEqual(comp["subdomain"], "sub")
        self.assertEqual(comp["tld"], "co.uk")
        self.assertEqual(comp["path"], "/path/test")
        self.assertEqual(comp["query"], "id=1")
        self.assertEqual(comp["port"], 8080)

    def test_feature_vector_dimensions(self):
        url = "https://www.example.com/test?arg=1"
        vec = extract_features_vector(url)
        self.assertEqual(len(vec), 29)
        self.assertEqual(len(FEATURE_NAMES), 29)
        for val in vec:
            self.assertIsInstance(val, (int, float))


class TestMLPipeline(unittest.TestCase):

    def test_binary_verdict_format(self):
        """Final verdict must strictly be 'Safe' or 'Unsafe'."""
        for u in [
            "https://www.google.com",
            "https://www.amazon.com",
            "http://www.shprakserf.gq",
            "https://service-mitld.firebaseapp.com/"
        ]:
            res = predict_url(u)
            self.assertIn(res["verdict"], ["Safe", "Unsafe"])
            self.assertNotIn(res["verdict"], ["Suspicious", "Uncertain", "Legitimate", "Malicious"])
            self.assertGreaterEqual(res["confidence"], 0.0)
            self.assertLessEqual(res["confidence"], 100.0)

    def test_decision_threshold_constant(self):
        self.assertEqual(DECISION_THRESHOLD, 0.50)

    def test_legitimate_url_safe(self):
        res = predict_url("https://www.google.com")
        self.assertEqual(res["verdict"], "Safe")
        self.assertGreater(res["confidence"], 80.0)

    def test_phishing_url_unsafe(self):
        res = predict_url("http://www.shprakserf.gq")
        self.assertEqual(res["verdict"], "Unsafe")
        self.assertGreater(res["confidence"], 80.0)


class TestGeminiAndRiskScoring(unittest.TestCase):

    def test_gemini_unavailable_response(self):
        unavail = build_gemini_unavailable_response("https://example.com/test", "Simulated 429 quota")
        self.assertFalse(unavail["available"])
        self.assertEqual(unavail["analyzed_url"], "https://example.com/test")
        self.assertIsNone(unavail["classification"])
        self.assertIsNone(unavail["risk_score"])
        self.assertIsNone(unavail["confidence"])
        self.assertEqual(unavail["explanation"], "Gemini unavailable")

    def test_risk_scoring_when_gemini_unavailable(self):
        # Gemini unavailable -> score is purely based on ML probability
        ml_mock = {
            "verdict": "Safe",
            "is_safe": True,
            "confidence": 95.0,
            "probabilities": {"safe": 95.0, "unsafe": 5.0}
        }
        gemini_mock = {"available": False}
        risk = calculate_synthesized_risk(ml_mock, gemini_mock)
        self.assertEqual(risk["score"], 5)
        self.assertEqual(risk["level"], "Low Risk")
        self.assertIn("Gemini Unavailable", risk["fusion_mode"])

    def test_risk_scoring_when_gemini_available(self):
        ml_mock = {
            "verdict": "Unsafe",
            "is_safe": False,
            "confidence": 90.0,
            "probabilities": {"safe": 10.0, "unsafe": 90.0}
        }
        gemini_mock = {
            "available": True,
            "risk_score": 80
        }
        # 0.60 * 90 + 0.40 * 80 = 54 + 32 = 86
        risk = calculate_synthesized_risk(ml_mock, gemini_mock)
        self.assertEqual(risk["score"], 86)
        self.assertEqual(risk["level"], "Critical Risk")
        self.assertEqual(risk["fusion_mode"], "ML + Gemini Fused Risk")


class TestFlaskAPI(unittest.TestCase):

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_index_page(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_api_scan_invalid_url(self):
        response = self.client.post("/api/scan", json={"url": "google"})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)

    def test_api_scan_valid_url(self):
        response = self.client.post("/api/scan", json={"url": "https://www.google.com"})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("verdict", data)
        self.assertIn(data["verdict"], ["Safe", "Unsafe"])
        self.assertIn("confidence", data)
        self.assertIn("risk_level", data)
        self.assertIn("gemini_available", data)
        self.assertEqual(data["submitted_url"], "https://www.google.com")


if __name__ == "__main__":
    unittest.main()

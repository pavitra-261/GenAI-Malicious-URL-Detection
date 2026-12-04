import sys
import os
sys.path.insert(0, r"C:\Users\pavit\OneDrive\Desktop - Copy\Desktop\01")

from app import app
from utils.gemini_analyzer import analyze_url_with_gemini

print("=== Direct Test: analyze_url_with_gemini('https://www.google.com') ===")
res = analyze_url_with_gemini("https://www.google.com")
print("Available:", res.get("available"))
print("Verdict:", res.get("verdict"))
print("Risk Score:", res.get("risk_score"))
print("Threat Category:", res.get("threat_category"))
print("Explanation:", res.get("explanation"))
print("Source:", res.get("source"))

print("\n=== Flask API Endpoint Test: POST /api/scan with https://www.google.com ===")
with app.test_client() as client:
    resp = client.post("/api/scan", json={"url": "https://www.google.com"})
    data = resp.get_json()
    gemini = data["gemini_evaluation"]
    print("API Gemini Available:", gemini.get("available"))
    print("API Gemini Verdict:", gemini.get("verdict"))
    print("API Gemini Risk Score:", gemini.get("risk_score"))
    print("API Gemini Threat Category:", gemini.get("threat_category"))
    print("API Gemini Explanation:", gemini.get("explanation"))

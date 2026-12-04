import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.feature_extractor import extract_feature_dict
from utils.ml_model import predict_url
from utils.gemini_analyzer import analyze_url_with_gemini
from utils.risk_scoring import calculate_synthesized_risk

test_urls = [
    "https://www.example.com",
    "https://example.com",
    "https://www.google.com",
    "https://google.com",
    "https://www.python.org",
    "https://python.org"
]

print("=" * 80, flush=True)
print("RUNNING DIAGNOSTIC TEST ON 6 URLS", flush=True)
print("=" * 80, flush=True)

for url in test_urls:
    print(f"Testing {url}...", flush=True)
    feat = extract_feature_dict(url)
    ml = predict_url(url)
    gem = analyze_url_with_gemini(url, feat)
    risk = calculate_synthesized_risk(ml, gem, feat)
    disagree = bool(gem.get("available") and gem.get("verdict") and gem.get("verdict") != ml.get("verdict"))
    
    print(f"URL: {url}", flush=True)
    print(f"  ML Verdict: {ml['verdict']} | Prob Unsafe: {ml['probabilities']['unsafe']}% | Confidence: {ml['confidence']}%", flush=True)
    print(f"  Gemini Verdict: {gem.get('verdict')} | Risk Score: {gem.get('risk_score')}/100 | Available: {gem.get('available')}", flush=True)
    print(f"  Final Score: {risk['score']} | Risk Tier: {risk['level']} | Mode: {risk['fusion_mode']}", flush=True)
    print(f"  Disagreement Displayed: {disagree}", flush=True)
    print("-" * 80, flush=True)

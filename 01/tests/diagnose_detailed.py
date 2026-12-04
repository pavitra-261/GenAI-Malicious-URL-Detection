"""
Detailed Diagnostic Script for inspecting www vs no-www URL evaluation.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.feature_extractor import extract_feature_dict, extract_features_vector, FEATURE_NAMES
from utils.ml_model import predict_url, load_model
from utils.risk_scoring import calculate_synthesized_risk

test_pairs = [
    ("https://www.example.com", "https://example.com"),
    ("https://www.wikipedia.org", "https://wikipedia.org"),
    ("https://www.cloudflare.com", "https://cloudflare.com"),
    ("https://www.python.org", "https://python.org"),
    ("https://www.github.com", "https://github.com"),
    ("https://www.google.com", "https://google.com"),
    ("https://www.mozilla.org", "https://mozilla.org"),
    ("https://www.kernel.org", "https://kernel.org")
]

print("=" * 90, flush=True)
print("DIAGNOSTIC TEST: ML & RISK SCORING EVALUATION (www vs no-www)", flush=True)
print("=" * 90, flush=True)

model, meta = load_model()
print(f"Model loaded: {type(model).__name__}", flush=True)
if meta:
    print(f"Metadata metrics: {meta.get('metrics')}", flush=True)

for url_www, url_no_www in test_pairs:
    print(f"\n" + "=" * 80, flush=True)
    print(f"URL PAIR: '{url_www}' vs '{url_no_www}'", flush=True)
    print("=" * 80, flush=True)
    
    # 1. Feature extraction
    f_www = extract_feature_dict(url_www)
    f_nowww = extract_feature_dict(url_no_www)
    
    vec_www = extract_features_vector(url_www)
    vec_nowww = extract_features_vector(url_no_www)
    
    print("\n--- 1. FEATURE DIFFERENCES ---", flush=True)
    diff_found = False
    for i, name in enumerate(FEATURE_NAMES):
        v1 = vec_www[i]
        v2 = vec_nowww[i]
        if v1 != v2:
            diff_found = True
            print(f"   [Feature {i:02d}: {name:<25}] www={v1:<8} | no-www={v2:<8} (diff={v2-v1:+})", flush=True)
    if not diff_found:
        print("   No numerical feature differences!", flush=True)
        
    # 2. ML Prediction
    ml_www = predict_url(url_www)
    ml_nowww = predict_url(url_no_www)
    
    print("\n--- 2. RANDOM FOREST ML PREDICTION ---", flush=True)
    print(f"   [www]   : Verdict = {ml_www['verdict']:<8} | Prob(Safe) = {ml_www['probabilities']['safe']:>5.1f}% | Prob(Unsafe) = {ml_www['probabilities']['unsafe']:>5.1f}%", flush=True)
    print(f"   [no-www]: Verdict = {ml_nowww['verdict']:<8} | Prob(Safe) = {ml_nowww['probabilities']['safe']:>5.1f}% | Prob(Unsafe) = {ml_nowww['probabilities']['unsafe']:>5.1f}%", flush=True)
    
    # 3. Risk Calculation when Gemini is Unavailable (Pure ML mode)
    risk_offline_www = calculate_synthesized_risk(ml_www, {"available": False}, f_www)
    risk_offline_nowww = calculate_synthesized_risk(ml_nowww, {"available": False}, f_nowww)
    
    print("\n--- 3. RISK SYNTHESIS (GEMINI UNAVAILABLE / PURE ML) ---", flush=True)
    print(f"   [www]   : Risk Score = {risk_offline_www['score']:>3}/100 -> Risk Tier: {risk_offline_www['level']}", flush=True)
    print(f"   [no-www]: Risk Score = {risk_offline_nowww['score']:>3}/100 -> Risk Tier: {risk_offline_nowww['level']}", flush=True)
    
    # 4. Risk Calculation when Gemini returns Safe (Risk Score = 0)
    mock_gemini_safe = {"available": True, "verdict": "Safe", "risk_score": 0, "confidence": 95}
    risk_fused_www = calculate_synthesized_risk(ml_www, mock_gemini_safe, f_www)
    risk_fused_nowww = calculate_synthesized_risk(ml_nowww, mock_gemini_safe, f_nowww)
    
    print("\n--- 4. RISK SYNTHESIS (GEMINI AVAILABLE & SAFE [Risk=0]) ---", flush=True)
    print(f"   [www]   : Fused Risk Score = {risk_fused_www['score']:>3}/100 -> Risk Tier: {risk_fused_www['level']}", flush=True)
    print(f"   [no-www]: Fused Risk Score = {risk_fused_nowww['score']:>3}/100 -> Risk Tier: {risk_fused_nowww['level']}", flush=True)

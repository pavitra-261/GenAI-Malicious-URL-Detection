import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.feature_extractor import extract_feature_dict
from utils.ml_model import predict_url
from utils.gemini_analyzer import analyze_url_with_gemini
from utils.risk_scoring import calculate_synthesized_risk

urls = [
    "https://www.example.com",
    "https://example.com",
    "https://www.google.com",
    "https://google.com",
    "https://www.python.org",
    "https://python.org"
]

print("=" * 80, flush=True)
print("COMPREHENSIVE FINAL VERIFICATION REPORT", flush=True)
print("=" * 80, flush=True)

results = []

for u in urls:
    print(f"\nScanning: {u}...", flush=True)
    features = extract_feature_dict(u)
    ml_result = predict_url(u)
    gemini_result = analyze_url_with_gemini(u, features)
    risk_info = calculate_synthesized_risk(ml_result, gemini_result, features)
    
    # Check disagreement condition exactly as implemented in result.html
    disagreement_displayed = bool(
        gemini_result.get("available") and
        gemini_result.get("verdict") and
        gemini_result.get("verdict") != ml_result.get("verdict")
    )
    
    prob_unsafe = ml_result['probabilities']['unsafe']
    gemini_risk = gemini_result.get('risk_score', 'N/A')
    
    entry = {
        "url": u,
        "ml_verdict": ml_result["verdict"],
        "ml_confidence": ml_result["confidence"],
        "ml_prob_unsafe": prob_unsafe,
        "gemini_verdict": gemini_result.get("verdict", "N/A"),
        "gemini_risk": gemini_risk,
        "gemini_available": gemini_result.get("available", False),
        "final_score": risk_info["score"],
        "final_tier": risk_info["level"],
        "fusion_mode": risk_info["fusion_mode"],
        "disagreement": disagreement_displayed,
        "structural_indicators": risk_info["structural_indicators"]
    }
    results.append(entry)
    
    print(f"  ML Verdict           : {entry['ml_verdict']} ({entry['ml_confidence']}%, Unsafe Prob: {entry['ml_prob_unsafe']}%)", flush=True)
    print(f"  Gemini Verdict       : {entry['gemini_verdict']} (Risk Score: {entry['gemini_risk']}/100)", flush=True)
    print(f"  Final Synthesized    : {entry['final_score']} / 100", flush=True)
    print(f"  Final Risk Tier      : {entry['final_tier']}", flush=True)
    print(f"  Disagreement Banner  : {'YES (Displayed)' if entry['disagreement'] else 'NO (Agreed)'}", flush=True)
    print(f"  Fusion Mode          : {entry['fusion_mode']}", flush=True)
    time.sleep(1)

print("\n" + "=" * 80, flush=True)
print("TEST SUMMARY COMPLETE", flush=True)
print("=" * 80, flush=True)

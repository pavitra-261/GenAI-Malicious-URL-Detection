"""
Diagnostic script for inspecting differences between www and no-www URLs.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.feature_extractor import extract_feature_dict, extract_features_vector, FEATURE_NAMES
from utils.ml_model import predict_url, load_model
from utils.risk_scoring import calculate_synthesized_risk
from utils.gemini_analyzer import analyze_url_with_gemini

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

print("=" * 90)
print("DIAGNOSTIC TEST: www vs no-www URL comparison")
print("=" * 90)

model, meta = load_model()
print(f"Model loaded: {type(model).__name__}")
if meta:
    print(f"Metadata: {meta.get('metrics')}")

for url_www, url_no_www in test_pairs:
    print(f"\n" + "-" * 80)
    print(f"PAIR: {url_www}  vs  {url_no_www}")
    print("-" * 80)
    
    # 1. Feature extraction
    f_www = extract_feature_dict(url_www)
    f_nowww = extract_feature_dict(url_no_www)
    
    # Find feature differences
    diffs = {}
    for k in f_www:
        if f_www[k] != f_nowww[k]:
            diffs[k] = (f_www[k], f_nowww[k])
    print(f"Feature Differences (www -> no-www):")
    for k, (v1, v2) in diffs.items():
        print(f"   {k}: {v1} -> {v2}")
    
    # 2. ML Prediction
    ml_www = predict_url(url_www)
    ml_nowww = predict_url(url_no_www)
    print(f"\nML Prediction:")
    print(f"   [www]   : Verdict={ml_www['verdict']}, Prob(Safe)={ml_www['probabilities']['safe']}%, Prob(Unsafe)={ml_www['probabilities']['unsafe']}%, Conf={ml_www['confidence']}%")
    print(f"   [no-www]: Verdict={ml_nowww['verdict']}, Prob(Safe)={ml_nowww['probabilities']['safe']}%, Prob(Unsafe)={ml_nowww['probabilities']['unsafe']}%, Conf={ml_nowww['confidence']}%")
    
    # 3. Gemini / Fallback analysis
    gem_www = analyze_url_with_gemini(url_www, f_www)
    gem_nowww = analyze_url_with_gemini(url_no_www, f_nowww)
    print(f"\nGemini Analysis:")
    print(f"   [www]   : Avail={gem_www['available']}, Verdict={gem_www.get('verdict')}, RiskScore={gem_www.get('risk_score')}, Source={gem_www.get('source')}")
    print(f"   [no-www]: Avail={gem_nowww['available']}, Verdict={gem_nowww.get('verdict')}, RiskScore={gem_nowww.get('risk_score')}, Source={gem_nowww.get('source')}")
    
    # 4. Risk Scoring
    risk_www = calculate_synthesized_risk(ml_www, gem_www, f_www)
    risk_nowww = calculate_synthesized_risk(ml_nowww, gem_nowww, f_nowww)
    print(f"\nFinal Risk Synthesis:")
    print(f"   [www]   : Final Score={risk_www['score']}/100, Tier={risk_www['level']}, Mode={risk_www['fusion_mode']}")
    print(f"   [no-www]: Final Score={risk_nowww['score']}/100, Tier={risk_nowww['level']}, Mode={risk_nowww['fusion_mode']}")

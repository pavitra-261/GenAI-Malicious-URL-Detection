import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.gemini_analyzer import analyze_url_with_gemini

for url in ['https://www.example.com', 'https://example.com', 'https://www.wikipedia.org', 'https://wikipedia.org']:
    print(f"Testing Gemini API on '{url}'...", flush=True)
    res = analyze_url_with_gemini(url)
    print(f"  Available: {res.get('available')}", flush=True)
    print(f"  Verdict: {res.get('verdict')}", flush=True)
    print(f"  Risk Score: {res.get('risk_score')}", flush=True)
    print(f"  Threat Category: {res.get('threat_category')}", flush=True)
    print(f"  Error: {res.get('error')}", flush=True)
    print("-" * 50, flush=True)

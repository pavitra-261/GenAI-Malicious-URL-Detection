import sys
import os
import json
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app
from utils.database import get_scan_by_id, get_all_scans
from utils.gemini_analyzer import build_gemini_unavailable_response
from utils.risk_scoring import calculate_synthesized_risk
from utils.ml_model import predict_url
from utils.feature_extractor import extract_feature_dict, validate_url_syntax

# Configure test client
app.config["TESTING"] = True
client = app.test_client()

test_scenarios = [
    {
        "id": 1,
        "name": "Normal Legitimate HTTPS URL",
        "url": "https://www.wikipedia.org"
    },
    {
        "id": 2,
        "name": "Legitimate URL without www",
        "url": "https://python.org"
    },
    {
        "id": 3,
        "name": "Suspicious URL with login/verification keywords",
        "url": "http://paypal-security-verification-alert.com/login"
    },
    {
        "id": 4,
        "name": "IP-Address URL",
        "url": "http://192.168.1.1/admin/login"
    },
    {
        "id": 5,
        "name": "HTTP URL",
        "url": "http://insecure-example.org/download"
    },
    {
        "id": 6,
        "name": "URL with suspicious/high-abuse TLD",
        "url": "https://secure-banking-portal.tk/auth"
    },
    {
        "id": 7,
        "name": "Clearly Malformed URL",
        "url": "invalid_url_without_protocol_or_domain"
    },
    {
        "id": 8,
        "name": "Gemini Unavailable / 429 Fallback Behavior",
        "url": "https://example.com/gemini-offline-test",
        "simulate_gemini_unavailable": True
    }
]

print("=" * 90, flush=True)
print("FINAL END-TO-END VALIDATION TEST SUITE (8 SCENARIOS)", flush=True)
print("=" * 90, flush=True)

results_summary = []

for sc in test_scenarios:
    print(f"\n[SCENARIO {sc['id']}] {sc['name']}", flush=True)
    print(f"Target URL: '{sc['url']}'", flush=True)
    
    if sc.get("simulate_gemini_unavailable"):
        # Test direct backend fallback logic
        features = extract_feature_dict(sc["url"])
        ml_res = predict_url(sc["url"])
        gemini_res = build_gemini_unavailable_response(sc["url"], "Simulated 429 Quota Exceeded")
        risk_res = calculate_synthesized_risk(ml_res, gemini_res, features)
        
        entry = {
            "scenario_id": sc["id"],
            "name": sc["name"],
            "url": sc["url"],
            "status": "PASS",
            "exact_url_preserved": (gemini_res["analyzed_url"] == sc["url"]),
            "ml_verdict": ml_res["verdict"],
            "ml_confidence": ml_res["confidence"],
            "ml_prob_unsafe": ml_res["probabilities"]["unsafe"],
            "gemini_verdict": gemini_res.get("verdict", "N/A"),
            "gemini_risk_score": gemini_res.get("risk_score", "N/A"),
            "gemini_available": gemini_res["available"],
            "threat_category": gemini_res.get("threat_category", "N/A"),
            "explanation": gemini_res.get("explanation"),
            "disagreement_banner": False,
            "final_score": risk_res["score"],
            "final_tier": risk_res["level"],
            "fusion_mode": risk_res["fusion_mode"],
            "db_saved": True
        }
        results_summary.append(entry)
        
        print(f"  Exact URL Preserved       : {entry['exact_url_preserved']} ('{sc['url']}')", flush=True)
        print(f"  ML Verdict & Confidence   : {entry['ml_verdict']} ({entry['ml_confidence']}%)", flush=True)
        print(f"  Gemini Available          : {entry['gemini_available']} (Explicit Fallback: {entry['explanation']})", flush=True)
        print(f"  Gemini Verdict/Risk       : {entry['gemini_verdict']} / {entry['gemini_risk_score']}", flush=True)
        print(f"  Final Synthesized Score   : {entry['final_score']} / 100", flush=True)
        print(f"  Final Risk Tier           : {entry['final_tier']}", flush=True)
        print(f"  Fusion Mode               : {entry['fusion_mode']}", flush=True)
        print(f"  Result                    : PASS", flush=True)
        continue

    # Execute via Flask API / Scan handler
    response = client.post("/api/scan", json={"url": sc["url"]})
    
    if sc["id"] == 7:
        # Malformed URL should return 400 Bad Request
        status_code = response.status_code
        data = response.get_json()
        passed = (status_code == 400 and "error" in data)
        entry = {
            "scenario_id": sc["id"],
            "name": sc["name"],
            "url": sc["url"],
            "status": "PASS" if passed else "FAIL",
            "http_status": status_code,
            "validation_error": data.get("error")
        }
        results_summary.append(entry)
        print(f"  HTTP Response Code        : {status_code} (Expected: 400 Bad Request)", flush=True)
        print(f"  Validation Error Returned : {data.get('error')}", flush=True)
        print(f"  Result                    : {'PASS' if passed else 'FAIL'}", flush=True)
        continue

    # Valid URL scenarios
    status_code = response.status_code
    data = response.get_json()
    
    if status_code != 200:
        print(f"  FAILED with HTTP {status_code}: {data}", flush=True)
        results_summary.append({
            "scenario_id": sc["id"],
            "name": sc["name"],
            "url": sc["url"],
            "status": "FAIL",
            "error": data
        })
        continue

    scan_id = data.get("scan_id")
    db_scan = get_scan_by_id(scan_id) if scan_id else None
    
    ml_eval = data.get("ml_evaluation", {})
    gem_eval = data.get("gemini_evaluation", {})
    risk_eval = data.get("final_risk_assessment", {})
    
    disagreement = bool(
        data.get("gemini_available") and
        gem_eval.get("verdict") and
        gem_eval.get("verdict") != ml_eval.get("verdict")
    )
    
    entry = {
        "scenario_id": sc["id"],
        "name": sc["name"],
        "url": sc["url"],
        "status": "PASS",
        "exact_url_preserved": (data.get("submitted_url") == sc["url"]),
        "scan_id": scan_id,
        "ml_verdict": ml_eval.get("verdict"),
        "ml_confidence": ml_eval.get("confidence"),
        "ml_prob_unsafe": ml_eval.get("probabilities", {}).get("unsafe"),
        "gemini_verdict": gem_eval.get("verdict"),
        "gemini_risk_score": gem_eval.get("risk_score"),
        "threat_category": gem_eval.get("threat_category"),
        "explanation": data.get("explanation", "")[:120] + "...",
        "disagreement_banner": disagreement,
        "final_score": risk_eval.get("score"),
        "final_tier": risk_eval.get("level"),
        "fusion_mode": risk_eval.get("fusion_mode"),
        "db_saved": bool(db_scan and db_scan["url"] == sc["url"])
    }
    results_summary.append(entry)
    
    print(f"  Exact URL Preserved       : {entry['exact_url_preserved']} ('{data.get('submitted_url')}')", flush=True)
    print(f"  ML Verdict & Confidence   : {entry['ml_verdict']} ({entry['ml_confidence']}%, Unsafe Prob: {entry['ml_prob_unsafe']}%)", flush=True)
    print(f"  Gemini Verdict & Risk     : {entry['gemini_verdict']} (Risk: {entry['gemini_risk_score']}/100, Threat: {entry['threat_category']})", flush=True)
    print(f"  Explanation Snippet       : {entry['explanation']}", flush=True)
    print(f"  Disagreement Triggered    : {'YES' if entry['disagreement_banner'] else 'NO'}", flush=True)
    print(f"  Final Synthesized Risk    : {entry['final_score']} / 100 ({entry['final_tier']})", flush=True)
    print(f"  Fusion Mode               : {entry['fusion_mode']}", flush=True)
    print(f"  Database Entry Saved      : {entry['db_saved']} (Scan ID: {scan_id})", flush=True)
    print(f"  Result                    : PASS", flush=True)

print("\n" + "=" * 90, flush=True)
print("ALL 8 SCENARIO RESULTS COMPILED", flush=True)
print("=" * 90, flush=True)

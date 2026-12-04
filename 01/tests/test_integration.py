"""
End-to-end integration test for independent ML + Gemini classification.
Verifies the complete flow: URL -> validation -> ML -> Gemini -> result.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import app
import inspect
from utils.gemini_analyzer import analyze_url_with_gemini

def run_tests():
    print("=" * 70)
    print("  END-TO-END INTEGRATION TEST")
    print("=" * 70)
    errors = []

    # Verify Gemini function signature does NOT accept ml_verdict
    sig = inspect.signature(analyze_url_with_gemini)
    params = list(sig.parameters.keys())
    print(f"\n[CHECK] Gemini function params: {params}")
    if "ml_verdict" in params or "ml_confidence" in params:
        errors.append("FAIL: gemini_analyzer still accepts ml_verdict/ml_confidence")
        print("  FAIL: ml_verdict/ml_confidence still in signature")
    else:
        print("  PASS: ml_verdict/ml_confidence removed from signature")

    with app.test_client() as client:
        # Test 1: Safe URL
        print("\n--- Test 1: https://www.google.com ---")
        resp = client.post("/api/scan", json={"url": "https://www.google.com"})
        data = resp.get_json()
        ml = data["ml_evaluation"]
        gemini = data["gemini_evaluation"]
        print(f"  ML verdict:       {ml['verdict']}")
        print(f"  ML confidence:    {ml['confidence']}%")
        print(f"  Gemini available: {gemini['available']}")
        print(f"  Gemini verdict:   {gemini.get('verdict', 'N/A')}")
        print(f"  Gemini risk_score:{gemini.get('risk_score', 'N/A')}")
        print(f"  Risk score:       {data['risk_score']}")
        print(f"  Risk level:       {data['risk_level']}")

        if ml["verdict"] not in ("Safe", "Unsafe"):
            errors.append(f"Test1: ML verdict is '{ml['verdict']}', expected Safe/Unsafe")
        if gemini["available"]:
            if gemini.get("verdict") not in ("Safe", "Unsafe"):
                errors.append(f"Test1: Gemini verdict is '{gemini.get('verdict')}', expected Safe/Unsafe")
        else:
            # Gemini unavailable (429) - verify no fake values
            if gemini.get("verdict") is not None:
                errors.append(f"Test1: Gemini unavailable but verdict is not None: {gemini.get('verdict')}")
            if gemini.get("risk_score") is not None:
                errors.append(f"Test1: Gemini unavailable but risk_score is not None: {gemini.get('risk_score')}")
            if gemini.get("classification") is not None:
                errors.append(f"Test1: Gemini unavailable but classification is not None")
            print("  PASS: Gemini unavailable, no fabricated values")

        # Test 2: Malicious URL
        print("\n--- Test 2: http://secure-login-verify-account.tk/update?id=123 ---")
        resp2 = client.post("/api/scan", json={"url": "http://secure-login-verify-account.tk/update?id=123"})
        data2 = resp2.get_json()
        ml2 = data2["ml_evaluation"]
        gemini2 = data2["gemini_evaluation"]
        print(f"  ML verdict:       {ml2['verdict']}")
        print(f"  ML confidence:    {ml2['confidence']}%")
        print(f"  Gemini available: {gemini2['available']}")
        print(f"  Gemini verdict:   {gemini2.get('verdict', 'N/A')}")
        print(f"  Risk score:       {data2['risk_score']}")

        if ml2["verdict"] != "Unsafe":
            errors.append(f"Test2: Expected ML verdict 'Unsafe', got '{ml2['verdict']}'")

        # Test 3: Invalid URL
        print("\n--- Test 3: Invalid URL 'google' ---")
        resp3 = client.post("/api/scan", json={"url": "google"})
        data3 = resp3.get_json()
        print(f"  Status code:      {resp3.status_code}")
        print(f"  Error:            {data3.get('error', 'N/A')}")
        if resp3.status_code != 400:
            errors.append(f"Test3: Expected 400, got {resp3.status_code}")

        # Test 4: Verify submitted_url preserved
        print("\n--- Test 4: URL preservation ---")
        test_url = "https://example.com/test?id=123&action=verify"
        resp4 = client.post("/api/scan", json={"url": test_url})
        data4 = resp4.get_json()
        print(f"  Submitted:        {test_url}")
        print(f"  Returned:         {data4.get('submitted_url', 'MISSING')}")
        if data4.get("submitted_url") != test_url:
            errors.append(f"Test4: URL not preserved. Got '{data4.get('submitted_url')}'")
        else:
            print("  PASS: URL preserved exactly")

        # Test 5: Web form scan (HTML rendering)
        print("\n--- Test 5: Web form POST /scan ---")
        resp5 = client.post("/scan", data={"url": "https://www.rbi.org.in"}, follow_redirects=True)
        print(f"  Status code:      {resp5.status_code}")
        html = resp5.data.decode("utf-8", errors="replace")
        has_ml_section = "Machine Learning Classification" in html
        has_gemini_section = "Gemini AI Independent Classification" in html
        has_url = "https://www.rbi.org.in" in html
        print(f"  Has ML section:   {has_ml_section}")
        print(f"  Has Gemini section: {has_gemini_section}")
        print(f"  Has submitted URL: {has_url}")
        if not has_ml_section:
            errors.append("Test5: ML Classification section missing from result page")
        if not has_gemini_section:
            errors.append("Test5: Gemini Independent Classification section missing from result page")
        if not has_url:
            errors.append("Test5: Submitted URL missing from result page")

    # Summary
    print("\n" + "=" * 70)
    if errors:
        print(f"  FAILED: {len(errors)} error(s)")
        for e in errors:
            print(f"    - {e}")
        sys.exit(1)
    else:
        print("  ALL INTEGRATION TESTS PASSED")
        print("=" * 70)
        sys.exit(0)


if __name__ == "__main__":
    run_tests()

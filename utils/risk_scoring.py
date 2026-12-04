"""
Risk Scoring & Final Decision Synthesis Module.

ARCHITECTURE:
1. ML Pipeline:
   - 29-feature extraction + Random Forest inference.
   - ML Classification is INFORMATIONAL ONLY.
   - ML classification does NOT become the final verdict.

2. Gemini Pipeline:
   - Independent AI threat intelligence analysis on exact submitted URL.
   - Gemini Classification is the FINAL RESULT.
   - If Gemini = Safe -> Final Result = Safe.
   - If Gemini = Unsafe -> Final Result = Unsafe.
   - ML classification does NOT override Gemini.

3. Disagreement Handling:
   - If ML and Gemini differ, a disagreement notification is displayed.
   - Gemini remains the final classification engine.

4. Gemini Unavailable Fallback:
   - If Gemini is unavailable, Final Result is "Gemini unavailable" (no fabricated classification).
   - ML classification is displayed separately as informational intelligence.
"""

import logging

logger = logging.getLogger(__name__)


def _clamp(value, minimum=0.0, maximum=100.0) -> float:
    return max(minimum, min(maximum, float(value)))


def _detect_structural_threats(features: dict, gemini_result: dict = None) -> list:
    """
    Identifies independently verified suspicious structural indicators from extracted features.
    Does NOT check domain names, whitelists, or www presence.
    """
    threats = []
    if not features:
        return threats

    # 1. Direct structural threat features from URL lexical analysis
    if features.get("is_ip_address", 0) == 1:
        threats.append("Raw IP address used as host")
    if features.get("is_suspicious_tld", 0) == 1:
        threats.append(f"Suspicious/High-Abuse TLD (.{features.get('tld', '')})")
    if features.get("has_suspicious_keywords", 0) == 1:
        kws = features.get("matched_keywords", [])
        threats.append(f"Credential/Security keywords detected: {', '.join(kws) if kws else 'keywords'}")
    if features.get("has_at_symbol", 0) == 1:
        threats.append("Embedded '@' symbol in URL authority")
    if features.get("is_shortened_url", 0) == 1:
        threats.append("URL shortening service detected")
    if features.get("is_punycode", 0) == 1:
        threats.append("Punycode / internationalized domain notation (potential homoglyph)")
    if features.get("count_encoded_chars", 0) > 2:
        threats.append(f"Abnormal URL hex/percent encoding ({features.get('count_encoded_chars')} characters)")
    if features.get("num_subdomains", 0) >= 3:
        threats.append(f"Excessive subdomain hierarchy ({features.get('num_subdomains')} subdomains)")
    if features.get("has_double_slash_redirect", 0) == 1:
        threats.append("Double slash redirect sequence in path")
    if features.get("has_hex_in_path", 0) == 1:
        threats.append("Hexadecimal encoding sequence in path")

    # 2. AI-detected active threats
    if gemini_result and gemini_result.get("available"):
        if gemini_result.get("has_brand_impersonation") is True:
            threats.append("Brand impersonation / typosquatting detected")
        if gemini_result.get("verdict") == "Unsafe" or float(gemini_result.get("risk_score", 0)) >= 50:
            category = gemini_result.get("threat_category", "Suspicious URL Structure")
            if category and category.lower() not in ["none", "benign", "benign legitimate domain", "safe"]:
                threats.append(f"AI Threat Classification: {category}")

    return threats


def calculate_synthesized_risk(
    ml_result: dict,
    gemini_result: dict,
    features: dict = None
) -> dict:
    """
    Final Result & Risk Assessment Module.
    Gemini independent classification is the FINAL RESULT.
    ML classification is INFORMATIONAL ONLY.
    """
    ml_result = ml_result or {}
    gemini_result = gemini_result or {}
    features = features or {}

    ml_verdict = ml_result.get("verdict", "Safe")
    gemini_available = bool(gemini_result.get("available", False))
    gemini_verdict = gemini_result.get("verdict") or gemini_result.get("classification")

    if gemini_available and gemini_verdict in ["Safe", "Unsafe"]:
        # FINAL RESULT RULE: Gemini is the final classification engine
        final_verdict = gemini_verdict
        is_safe = (final_verdict == "Safe")

        try:
            gemini_risk = float(gemini_result.get("risk_score", 0.0 if is_safe else 85.0))
            gemini_risk = _clamp(gemini_risk)
        except (ValueError, TypeError):
            gemini_risk = 0.0 if is_safe else 85.0

        final_score = int(round(gemini_risk))

        # Determine Risk Tier based on Gemini independent evaluation
        if final_score <= 24:
            risk_level = "Low Risk"
            badge_class = "risk-low"
            color = "#00ff9d"
            description = "URL exhibits typical benign characteristics. Assessed as SAFE by Google Gemini threat intelligence."
        elif final_score <= 49:
            risk_level = "Medium Risk"
            badge_class = "risk-medium"
            color = "#ffb703"
            description = "URL displays moderate structural indicators. Exercise caution before proceeding."
        elif final_score <= 74:
            risk_level = "High Risk"
            badge_class = "risk-high"
            color = "#fb8500"
            description = "Elevated threat indicators detected. Assessed as UNSAFE by Google Gemini threat intelligence."
        else:
            risk_level = "Critical Risk"
            badge_class = "risk-critical"
            color = "#ff0055"
            description = "Severe threat indicators identified. Do not visit or enter sensitive information."

        # Ensure tier consistency if Gemini classified as Unsafe with low raw score
        if not is_safe and final_score <= 24:
            final_score = 75
            risk_level = "Critical Risk"
            badge_class = "risk-critical"
            color = "#ff0055"
            description = "Severe threat indicators identified. Assessed as UNSAFE by Google Gemini threat intelligence."

        fusion_mode = "Google Gemini AI (Final Decision Engine)"
        disclaimer = (
            "Final Security Verdict: Determined independently by Google Gemini AI cybersecurity threat intelligence. "
            "Random Forest ML classification is displayed separately as informational intelligence only."
        )
    else:
        # Gemini is UNAVAILABLE
        final_verdict = "Gemini unavailable"
        is_safe = None
        final_score = None
        risk_level = "Unavailable"
        badge_class = "risk-unavailable"
        color = "#94a3b8"
        description = "Google Gemini AI is unavailable (offline or quota exceeded). Final verdict cannot be determined. ML is displayed for informational purposes only."
        fusion_mode = "Gemini Unavailable (ML Informational Only)"
        disclaimer = (
            "Final Result: Gemini AI was unavailable for this scan. "
            "No final classification or risk score was fabricated. "
            "Random Forest ML classification is displayed separately as informational intelligence only."
        )

    disagreement = bool(
        gemini_available and
        gemini_verdict and
        gemini_verdict != ml_verdict
    )

    structural_threats = _detect_structural_threats(features, gemini_result)

    return {
        "final_verdict": final_verdict,
        "is_safe": is_safe,
        "score": final_score,
        "level": risk_level,
        "badge_class": badge_class,
        "color": color,
        "description": description,
        "disclaimer": disclaimer,
        "gemini_available": gemini_available,
        "fusion_mode": fusion_mode,
        "disagreement": disagreement,
        "has_brand_impersonation": bool(gemini_result.get("has_brand_impersonation", False)),
        "structural_indicators": structural_threats
    }


def calculate_risk_score(is_malicious: bool, confidence: float, features: dict = None) -> dict:
    """Helper wrapper for backward compatibility."""
    verdict = "Unsafe" if is_malicious else "Safe"
    mock_ml = {
        "verdict": verdict,
        "is_safe": not is_malicious,
        "confidence": confidence,
        "probabilities": {
            "safe": 100.0 - confidence if is_malicious else confidence,
            "unsafe": confidence if is_malicious else 100.0 - confidence
        }
    }
    return calculate_synthesized_risk(mock_ml, {"available": False}, features)
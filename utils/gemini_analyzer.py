"""
Gemini Generative AI Independent Threat Intelligence Module.

Analyzes exact submitted URL strings for:
- Independent classification: "Safe" or "Unsafe"
- Risk severity score (0-100)
- Threat category
- Technical evidence and explanation
- Defensive recommendations

ARCHITECTURE:
- Gemini is an INDEPENDENT classifier. It does NOT receive the ML verdict.
- Both Random Forest and Gemini independently analyze the same submitted URL.
- Their verdicts may agree or disagree — both are displayed to the user.

CRITICAL DEFENSIVE RULES:
1. Exact submitted URL must be analyzed (no hardcoded URLs or domain whitelists).
2. Gemini does NOT open, crawl, visit, or scrape any URL.
3. If Gemini is unavailable (429 quota, network error, invalid key, timeout),
   DO NOT fabricate a Gemini response. Return available=False with null values.
"""

import os
import json
import logging
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

GEMINI_MODEL_NAME = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")


def build_gemini_unavailable_response(submitted_url: str, error_message: str = "Gemini API unavailable") -> dict:
    """
    Constructs an explicit unavailable response.
    Never fabricates classification, confidence, or risk score.
    """
    return {
        "available": False,
        "analyzed_url": submitted_url,
        "classification": None,
        "verdict": None,
        "risk_score": None,
        "confidence": None,
        "threat_category": None,
        "likely_platform": None,
        "explanation": "Gemini unavailable",
        "suspicious_patterns": [],
        "evidence": [],
        "indicators": [],
        "recommendation": "Gemini unavailable",
        "source": "Gemini unavailable",
        "error": error_message
    }


def analyze_url_with_gemini(
    submitted_url: str,
    url_evidence: dict = None
) -> dict:
    """
    Sends the EXACT submitted URL string and extracted URL evidence to Google Gemini API.

    Gemini independently classifies the URL as "Safe" or "Unsafe" based on
    URL-string analysis only (no crawling, no network access).

    The ML verdict is NOT passed to Gemini. Gemini makes its own determination.

    If Gemini fails for any reason (429, timeout, network error, missing key),
    returns an explicit unavailable payload without fake scores or labels.
    """
    submitted_url = (submitted_url or "").strip()
    if not submitted_url:
        return build_gemini_unavailable_response("", "Empty URL submitted")

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key.startswith("YOUR_") or api_key == "PLACEHOLDER":
        logger.info("Gemini API key is not configured. Returning explicit unavailable response.")
        return build_gemini_unavailable_response(submitted_url, "GEMINI_API_KEY not configured in .env")

    evidence = url_evidence or {}
    hostname = evidence.get("hostname", "")
    scheme = evidence.get("scheme", "")
    path = evidence.get("path", "")
    num_subdomains = evidence.get("num_subdomains", 0)
    url_length = evidence.get("url_length", len(submitted_url))
    has_at_symbol = evidence.get("has_at_symbol", 0)
    is_ip_address = evidence.get("is_ip_address", 0)
    is_shortened = evidence.get("is_shortened_url", 0)
    is_suspicious_tld = evidence.get("is_suspicious_tld", 0)
    tld = evidence.get("tld", "")
    matched_kws = evidence.get("matched_keywords", [])

    primary_model = os.getenv("GEMINI_MODEL", "gemini-flash-lite-latest").strip()
    candidate_models = []
    for m in [primary_model, "gemini-flash-lite-latest", "gemini-3-flash-preview", "gemini-2.5-flash"]:
        if m and m not in candidate_models:
            candidate_models.append(m)

    system_instruction = (
        "You are an expert defensive cybersecurity threat intelligence analyst specializing in "
        "URL analysis and phishing detection.\n\n"
        "YOUR ROLE: Independently classify the submitted URL as either \"Safe\" or \"Unsafe\".\n\n"
        "CRITICAL RULES:\n"
        "1. Analyze ONLY the exact submitted URL string and the supplied URL-derived structural evidence. "
        "DO NOT open, crawl, browse, scrape, or visit the remote server.\n"
        "2. You must independently determine whether this URL is \"Safe\" or \"Unsafe\". "
        "You are NOT told any other system's verdict. Make your own determination.\n"
        "3. Your verdict MUST be exactly one of: \"Safe\" or \"Unsafe\". No other values.\n"
        "4. Your risk_score must be an integer from 0 (completely safe) to 100 (maximum threat).\n"
        "5. Provide a detailed professional cybersecurity explanation referencing the specific URL.\n"
        "6. DO NOT use any hardcoded whitelists or blacklists of domains.\n"
        "7. Respond STRICTLY in valid JSON with no markdown formatting outside the JSON."
    )

    user_prompt = f"""
Analyze the following EXACT submitted URL for cybersecurity threats.
You must independently determine whether this URL is Safe or Unsafe.

TARGET URL: "{submitted_url}"

URL-Derived Structural Evidence:
- Protocol/Scheme: {scheme}
- Hostname: {hostname}
- Path: {path}
- URL Length: {url_length} characters
- Subdomain Count: {num_subdomains}
- TLD: {tld}
- Uses IP Address as Host: {"Yes" if is_ip_address else "No"}
- Contains @ Symbol: {"Yes" if has_at_symbol else "No"}
- Is URL Shortener: {"Yes" if is_shortened else "No"}
- Has Suspicious TLD: {"Yes" if is_suspicious_tld else "No"}
- Suspicious Keyword Matches: {matched_kws}

Based on your expert analysis of the URL string and the above structural evidence,
respond ONLY with a valid JSON object matching this exact schema:
{{
  "analyzed_url": "{submitted_url}",
  "verdict": "<exactly Safe or Unsafe>",
  "risk_score": <integer 0-100>,
  "threat_category": "<category such as 'Benign Legitimate Domain', 'Credential Harvesting', 'Suspicious URL Structure', 'Typosquatting Risk', 'URL Obfuscation', etc.>",
  "explanation": "<detailed, professional cybersecurity explanation specifically referencing {submitted_url}>",
  "indicators": ["<indicator 1>", "<indicator 2>"],
  "recommendation": "<practical defensive recommendation for users>"
}}
"""

    response_text = None
    used_model_name = primary_model
    last_error = None

    for model_name in candidate_models:
        try:
            # 1. Try modern google-genai SDK
            try:
                from google import genai
                from google.genai import types

                client = genai.Client(api_key=api_key)
                response = client.models.generate_content(
                    model=model_name,
                    contents=user_prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=system_instruction,
                        response_mime_type="application/json",
                        temperature=0.1,
                        max_output_tokens=1200
                    )
                )
                response_text = getattr(response, "text", None)
            except Exception as e_genai:
                logger.warning(f"google.genai call failed for model '{model_name}': {e_genai}. Attempting legacy google.generativeai...")
                import google.generativeai as legacy_genai
                legacy_genai.configure(api_key=api_key)
                model = legacy_genai.GenerativeModel(
                    model_name=model_name,
                    system_instruction=system_instruction
                )
                response = model.generate_content(
                    user_prompt,
                    generation_config={"response_mime_type": "application/json", "temperature": 0.1}
                )
                response_text = getattr(response, "text", None)

            if response_text:
                used_model_name = model_name
                break
        except Exception as err:
            last_error = err
            logger.warning(f"Gemini API call failed for model '{model_name}': {type(err).__name__} - {err}")
            continue

    try:
        if not response_text:
            raise last_error or ValueError("Gemini API returned empty responses for all candidate models")

        # Clean JSON markdown fences if present
        clean_text = response_text.strip()
        if clean_text.startswith("```json"):
            clean_text = clean_text[7:]
        elif clean_text.startswith("```"):
            clean_text = clean_text[3:]
        if clean_text.endswith("```"):
            clean_text = clean_text[:-3]
        clean_text = clean_text.strip()

        data = json.loads(clean_text)

        # Verify analyzed URL matches submitted URL
        analyzed_url = str(data.get("analyzed_url", "")).strip()
        if not analyzed_url or (analyzed_url != submitted_url and analyzed_url != submitted_url.rstrip("/")):
            logger.warning(f"Gemini returned analyzed_url='{analyzed_url}' which does not match submitted_url='{submitted_url}'. Binding to submitted_url.")
            analyzed_url = submitted_url

        # Parse Gemini's independent verdict — must be exactly "Safe" or "Unsafe"
        raw_verdict = str(data.get("verdict", data.get("classification", ""))).strip()
        if raw_verdict.lower() in ("safe", "legitimate", "benign", "good"):
            gemini_verdict = "Safe"
        elif raw_verdict.lower() in ("unsafe", "malicious", "phishing", "dangerous", "suspicious"):
            gemini_verdict = "Unsafe"
        else:
            # If Gemini returns an unexpected verdict string, default based on risk_score
            try:
                fallback_risk = int(data.get("risk_score", 50))
            except (ValueError, TypeError):
                fallback_risk = 50
            gemini_verdict = "Unsafe" if fallback_risk >= 50 else "Safe"
            logger.warning(f"Gemini returned unexpected verdict '{raw_verdict}'. Inferred '{gemini_verdict}' from risk_score={fallback_risk}.")

        # Parse and sanitize risk score (0-100)
        try:
            risk_score = int(data.get("risk_score", 50))
            risk_score = max(0, min(100, risk_score))
        except (ValueError, TypeError):
            risk_score = 50

        threat_category = str(data.get("threat_category", "Unknown")).strip()
        explanation = str(data.get("explanation", f"Gemini analysis conducted for {submitted_url}.")).strip()

        indicators = data.get("indicators", [])
        if isinstance(indicators, str):
            indicators = [indicators]
        elif not isinstance(indicators, list):
            indicators = []

        recommendation = str(data.get("recommendation", "Exercise standard web browsing caution.")).strip()

        logger.info(
            f"Gemini independent analysis complete for {submitted_url}: "
            f"verdict={gemini_verdict}, risk_score={risk_score}, model={used_model_name}"
        )

        return {
            "available": True,
            "analyzed_url": submitted_url,
            "classification": gemini_verdict,
            "verdict": gemini_verdict,
            "risk_score": risk_score,
            "confidence": None,  # Gemini does not produce a probability-based confidence
            "threat_category": threat_category,
            "likely_platform": threat_category,
            "explanation": explanation,
            "suspicious_patterns": indicators,
            "evidence": indicators,
            "indicators": indicators,
            "recommendation": recommendation,
            "source": f"Google Gemini ({used_model_name})",
            "error": None
        }

    except Exception as error:
        logger.warning(f"Gemini analysis failed for {submitted_url}: {type(error).__name__} - {error}")
        return build_gemini_unavailable_response(submitted_url, f"{type(error).__name__}: {str(error)}")
"""
====================================================================
CYBERDEFENSE AI - GENERATIVE AI THREAT INTELLIGENCE SYSTEM
Flask Web Application Backend
====================================================================
"""

import os
import logging
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, jsonify, flash
from dotenv import load_dotenv

# Load environment configuration
load_dotenv()

from utils.database import (
    init_db, insert_scan, get_all_scans, get_scan_by_id, 
    get_statistics, clear_history, get_active_db_type
)
from utils.feature_extractor import (
    sanitize_url, extract_feature_dict, validate_url_syntax, extract_url_components
)
from utils.ml_model import predict_url, is_model_loaded, get_model_metrics
from utils.risk_scoring import calculate_synthesized_risk
from utils.gemini_analyzer import analyze_url_with_gemini

# Setup Logging
LOGS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(LOGS_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOGS_DIR, "app.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("App")

# Initialize Flask App
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "cybersecurity_threat_intel_secret_key_2026")

# Initialize Database Schema on startup
with app.app_context():
    init_db()


@app.context_processor
def inject_global_context():
    """Provides common context variables to all Jinja2 templates."""
    return {
        "current_year": datetime.now().year,
        "db_backend": get_active_db_type(),
        "model_loaded": is_model_loaded(),
        "gemini_model_name": os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    }


# ====================================================================
# WEB ROUTES
# ====================================================================

@app.route("/", methods=["GET"])
def index():
    """Home Page: URL submission interface and quick test cases."""
    return render_template("index.html")


@app.route("/scan", methods=["GET", "POST"])
def scan_url_route():
    """
    Primary URL Scan Handler:
    1. Validates syntactic URL input.
    2. Preserves the exact submitted URL across all analysis steps.
    3. Extracts URL-only lexical and structural security features without visiting remote server.
    4. Executes Random Forest ML model inference -> Binary Verdict ("Safe" or "Unsafe").
    5. Queries Google Gemini AI with the EXACT submitted URL + extracted URL evidence as an explainable layer.
    6. Synthesizes transparent final risk assessment (no fabricated numbers when Gemini offline).
    7. Persists scan report into MySQL (or SQLite fallback).
    8. Renders comprehensive scan report page.
    """
    # If accessed via GET (browser refresh, direct navigation, bookmark), redirect to scanner
    if request.method == "GET":
        return redirect(url_for("index"))

    raw_url = request.form.get("url", "").strip()

    # 1. URL Validation
    is_valid, submitted_url, error_msg = validate_url_syntax(raw_url)
    if not is_valid:
        flash(f"Invalid URL syntax: {error_msg}. Please enter a valid URL with protocol (e.g., https://example.com).", "warning")
        return redirect(url_for("index"))

    logger.info(f"Initiating defensive security scan for target: {submitted_url}")

    try:
        # 2. URL-Only Feature Extraction & Component Parsing
        features = extract_feature_dict(submitted_url)
        url_components = extract_url_components(submitted_url)

        # 3. Machine Learning Inference (Random Forest) -> "Safe" or "Unsafe"
        ml_result = predict_url(submitted_url)

        # 4. Google Gemini Independent Threat Intelligence (Same Exact Submitted URL)
        #    Gemini does NOT receive the ML verdict — it classifies independently.
        gemini_result = analyze_url_with_gemini(
            submitted_url=submitted_url,
            url_evidence=features
        )

        # 5. Final Result & Risk Assessment
        risk_result = calculate_synthesized_risk(ml_result, gemini_result, features)

        # 6. Save to Database
        gemini_available = bool(gemini_result.get("available", False))
        final_verdict = risk_result.get("final_verdict") or ("Safe" if ml_result["is_safe"] else "Unsafe")
        scan_record = {
            "url": submitted_url,
            "prediction": final_verdict,
            "confidence": gemini_result.get("confidence") or ml_result["confidence"],
            "gemini_classification": gemini_result.get("classification") if gemini_available else None,
            "gemini_risk_score": gemini_result.get("risk_score") if gemini_available else None,
            "gemini_confidence": gemini_result.get("confidence") if gemini_available else None,
            "likely_platform": gemini_result.get("threat_category", "None") if gemini_available else None,
            "threat_type": gemini_result.get("threat_category", "None") if gemini_available else None,
            "risk_score": risk_result["score"] if risk_result["score"] is not None else 0,
            "risk_level": risk_result["level"],
            "threat_summary": gemini_result.get("explanation", "Gemini unavailable"),
            "suspicious_indicators": gemini_result.get("indicators", ml_result.get("indicators", [])),
            "evidence": gemini_result.get("evidence", []),
            "recommendations": [gemini_result.get("recommendation", "Exercise caution.")],
            "ai_analysis_source": gemini_result.get("source", "Gemini unavailable"),
            "gemini_available": gemini_available
        }

        scan_id = insert_scan(scan_record)
        logger.info(f"Scan completed (ID: {scan_id}, Final Verdict: {final_verdict}, Gemini: {gemini_available}, ML: {ml_result['verdict']})")

        # 7. Render Result Page
        return render_template(
            "result.html",
            scan_id=scan_id,
            url=submitted_url,
            submitted_url=submitted_url,
            url_components=url_components,
            ml_result=ml_result,
            gemini_result=gemini_result,
            risk_info=risk_result,
            final_verdict=risk_result["final_verdict"],
            risk_score=risk_result["score"],
            risk_level=risk_result["level"],
            features=features,
            model_status=ml_result.get("model_status")
        )

    except Exception as e:
        logger.error(f"Unexpected error during URL scan: {e}", exc_info=True)
        flash(f"An unexpected error occurred while analyzing the URL: {str(e)}", "danger")
        return redirect(url_for("index"))


@app.route("/scan/<int:scan_id>", methods=["GET"])
def view_scan_by_id(scan_id):
    """View a previously saved scan result from history."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("Scan record not found.", "warning")
        return redirect(url_for("history_page"))

    submitted_url = scan["url"]
    features = extract_feature_dict(submitted_url)
    url_components = extract_url_components(submitted_url)

    verdict = scan["prediction"]
    # Normalize legacy verdict strings to Safe / Unsafe
    if verdict.lower() in ["legitimate", "safe", "good", "benign"]:
        normalized_verdict = "Safe"
        is_safe = True
    else:
        normalized_verdict = "Unsafe"
        is_safe = False

    confidence = float(scan["confidence"])
    ml_result = {
        "verdict": normalized_verdict,
        "prediction": normalized_verdict,
        "is_safe": is_safe,
        "is_malicious": not is_safe,
        "confidence": confidence,
        "probabilities": {
            "safe": round(confidence if is_safe else 100.0 - confidence, 2),
            "unsafe": round(100.0 - confidence if is_safe else confidence, 2)
        },
        "is_trained": is_model_loaded(),
        "model_status": "Historical Database Record"
    }

    gemini_available = bool(scan.get("gemini_available", False))
    if gemini_available:
        gemini_classification = scan.get("gemini_classification", None)
        gemini_result = {
            "available": True,
            "classification": gemini_classification,
            "verdict": gemini_classification,
            "risk_score": scan.get("gemini_risk_score", scan["risk_score"]),
            "confidence": scan.get("gemini_confidence", None),
            "threat_category": scan.get("threat_type", "None"),
            "likely_platform": scan.get("likely_platform", "None"),
            "suspicious_patterns": scan.get("suspicious_indicators", []),
            "evidence": scan.get("evidence", []),
            "indicators": scan.get("suspicious_indicators", []),
            "recommendation": scan.get("threat_summary", ""),
            "explanation": scan.get("threat_summary", ""),
            "source": scan.get("ai_analysis_source", "Database Record")
        }
    else:
        gemini_result = {
            "available": False,
            "classification": None,
            "verdict": None,
            "risk_score": None,
            "confidence": None,
            "threat_category": None,
            "likely_platform": None,
            "suspicious_patterns": [],
            "evidence": [],
            "indicators": [],
            "recommendation": "Gemini unavailable",
            "explanation": scan.get("threat_summary", "Gemini unavailable"),
            "source": "Gemini unavailable"
        }

    risk_result = calculate_synthesized_risk(ml_result, gemini_result, features)
    risk_result["score"] = scan["risk_score"]
    risk_result["level"] = scan["risk_level"]

    return render_template(
        "result.html",
        scan_id=scan["id"],
        url=submitted_url,
        submitted_url=submitted_url,
        url_components=url_components,
        ml_result=ml_result,
        gemini_result=gemini_result,
        risk_info=risk_result,
        risk_score=scan["risk_score"],
        risk_level=scan["risk_level"],
        features=features,
        scanned_at=scan.get("scanned_at_str", "")
    )


@app.route("/dashboard", methods=["GET"])
def dashboard_page():
    """Security Analytics Dashboard displaying scan metrics and statistics."""
    stats = get_statistics()
    model_metrics = get_model_metrics()
    return render_template("dashboard.html", stats=stats, model_metrics=model_metrics)


@app.route("/history", methods=["GET"])
def history_page():
    """Scan History Log with search and export capabilities."""
    scans = get_all_scans(limit=200)
    return render_template("history.html", scans=scans)


@app.route("/clear-history", methods=["POST"])
def clear_history_route():
    """Clears all scan history entries."""
    success = clear_history()
    if success:
        flash("Scan history cleared successfully.", "success")
    else:
        flash("Failed to clear scan history.", "danger")
    return redirect(url_for("history_page"))


# ====================================================================
# REST API ENDPOINTS
# ====================================================================

@app.route("/api/scan", methods=["GET", "POST"])
def api_scan():
    """
    Programmatic REST API endpoint for defensive URL scanning.
    Guarantees exact binary verdict: "Safe" or "Unsafe".
    """
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form
        raw_url = data.get("url", "").strip()
    else:
        raw_url = request.args.get("url", "").strip()

    if not raw_url:
        return jsonify({"error": "Missing 'url' parameter"}), 400

    # Validate URL syntax
    is_valid, submitted_url, error_msg = validate_url_syntax(raw_url)
    if not is_valid:
        return jsonify({"error": f"Invalid URL syntax: {error_msg}"}), 400

    try:
        features = extract_feature_dict(submitted_url)
        url_components = extract_url_components(submitted_url)

        # 1. Random Forest ML inference -> "Safe" or "Unsafe"
        ml_result = predict_url(submitted_url)

        # 2. Google Gemini Independent AI Classification (Exact Submitted URL)
        gemini_result = analyze_url_with_gemini(
            submitted_url=submitted_url,
            url_evidence=features
        )

        # 3. Final Result & Risk Scoring
        risk_result = calculate_synthesized_risk(ml_result, gemini_result, features)

        gemini_available = bool(gemini_result.get("available", False))
        final_verdict = risk_result.get("final_verdict") or ("Safe" if ml_result["is_safe"] else "Unsafe")
        scan_record = {
            "url": submitted_url,
            "prediction": final_verdict,
            "confidence": gemini_result.get("confidence") or ml_result["confidence"],
            "gemini_classification": gemini_result.get("classification") if gemini_available else None,
            "gemini_risk_score": gemini_result.get("risk_score") if gemini_available else None,
            "gemini_confidence": gemini_result.get("confidence") if gemini_available else None,
            "likely_platform": gemini_result.get("threat_category", "None") if gemini_available else None,
            "threat_type": gemini_result.get("threat_category", "None") if gemini_available else None,
            "risk_score": risk_result["score"] if risk_result["score"] is not None else 0,
            "risk_level": risk_result["level"],
            "threat_summary": gemini_result.get("explanation", "Gemini unavailable"),
            "suspicious_indicators": gemini_result.get("indicators", ml_result.get("indicators", [])),
            "evidence": gemini_result.get("evidence", []),
            "recommendations": [gemini_result.get("recommendation", "Exercise caution.")],
            "ai_analysis_source": gemini_result.get("source", "Gemini unavailable"),
            "gemini_available": gemini_available
        }
        scan_id = insert_scan(scan_record)

        # Canonical API Response
        return jsonify({
            "status": "success",
            "scan_id": scan_id,
            "submitted_url": submitted_url,
            "url": submitted_url,
            "final_result": {
                "verdict": risk_result["final_verdict"],
                "decision_engine": "Google Gemini AI (Independent Final Classification Engine)",
                "risk_score": risk_result["score"],
                "risk_level": risk_result["level"],
                "disclaimer": risk_result.get("disclaimer")
            },
            "verdict": risk_result["final_verdict"],
            "risk_score": risk_result["score"],
            "risk_level": risk_result["level"],
            "explanation": gemini_result.get("explanation", "Gemini unavailable"),
            "gemini_available": gemini_available,
            "ml_classification": {
                "verdict": ml_result["verdict"],
                "confidence": ml_result["confidence"],
                "probabilities": ml_result["probabilities"],
                "engine": "RandomForestClassifier",
                "role": "Informational Only",
                "is_informational": True,
                "is_trained": ml_result.get("is_trained", False),
                "model_status": ml_result.get("model_status")
            },
            "gemini_classification": gemini_result,
            "disagreement": risk_result.get("disagreement", False),
            "url_components": url_components,
            "features": features
        })

    except Exception as e:
        logger.error(f"API scan error: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """REST API endpoint returning summary metrics for dashboard charts."""
    stats = get_statistics()
    return jsonify(stats)


# ====================================================================
# ERROR HANDLERS
# ====================================================================

@app.errorhandler(404)
def not_found_error(error):
    return render_template("error.html", error_code=404, error_message="Page Not Found"), 404


@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Server 500 Error: {error}")
    return render_template("error.html", error_code=500, error_message="Internal Server Error"), 500


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("FLASK_DEBUG", "True").lower() in ("true", "1", "yes")
    print("\n" + "=" * 70)
    print("  CYBERDEFENSE AI - GENERATIVE AI THREAT INTELLIGENCE SYSTEM")
    print("=" * 70)
    print(f"  * Local Web Server : http://127.0.0.1:{port}")
    print(f"  * Primary Database : MySQL ({os.getenv('DB_HOST')}:{os.getenv('DB_PORT')}/{os.getenv('DB_NAME')})")
    print(f"  * Active Backend   : {get_active_db_type()}")
    print(f"  * ML Model Loaded  : {is_model_loaded()}")
    print(f"  * Auto-Reloader    : Disabled (stable mode)")
    print("=" * 70 + "\n")
    # use_reloader=False: Prevents Werkzeug's file watcher from scanning Python's
    # standard library (encodings/, concurrent/, unittest/, etc.) and restarting
    # the server mid-request when those modules are first imported during
    # ML inference or Gemini API calls. This was causing ERR_CONNECTION_RESET.
    # debug=True is kept for detailed error pages and logging.
    app.run(host="127.0.0.1", port=port, debug=debug, use_reloader=False)
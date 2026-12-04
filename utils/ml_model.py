"""
Machine Learning Model Inference Module.
Loads trained Random Forest model and metadata to classify URLs as Safe or Unsafe.

DATASET LABEL SPECIFICATION (PhiUSIIL Phishing URL Dataset):
- Label 1: Legitimate / Safe (134,850 samples in dataset)
- Label 0: Phishing / Unsafe (100,945 samples in dataset)

RANDOM FOREST MODEL SPECIFICATION:
- Model: RandomForestClassifier
- Classes: [0, 1]
  * Index 0 (Class 0): Unsafe (Phishing / Malicious)
  * Index 1 (Class 1): Safe (Legitimate / Benign)
- Probability mapping:
  * prob[0] = Probability(Unsafe)
  * prob[1] = Probability(Safe)
- Fixed Documented Decision Threshold:
  * DECISION_THRESHOLD = 0.50 (50.0%)
  * If prob_safe >= 50.0% -> verdict = "Safe" (confidence = prob_safe)
  * Else (prob_safe < 50.0%) -> verdict = "Unsafe" (confidence = prob_unsafe)
"""

import os
import joblib
import logging
import numpy as np
from utils.feature_extractor import extract_feature_dict, extract_features_vector, get_suspicious_indicators_list

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "url_classifier.pkl")
METADATA_PATH = os.path.join(BASE_DIR, "models", "feature_metadata.pkl")

# Fixed documented decision threshold on predicted probability of Safe (Class 1)
# Standard Bayesian decision boundary: >= 0.50 (50%) -> Safe, < 0.50 -> Unsafe
DECISION_THRESHOLD = 0.50

# Cached model and metadata references
_MODEL = None
_METADATA = None


def is_model_loaded() -> bool:
    """Checks if the trained model artifact is available on disk."""
    return os.path.exists(MODEL_PATH)


def load_model(force_reload=False):
    """Loads the trained Random Forest model and metadata from disk."""
    global _MODEL, _METADATA
    
    if _MODEL is not None and not force_reload:
        return _MODEL, _METADATA

    if not os.path.exists(MODEL_PATH):
        logger.warning(f"Trained model not found at {MODEL_PATH}. Run 'python train_model.py' to train the model.")
        return None, None

    try:
        _MODEL = joblib.load(MODEL_PATH)
        if os.path.exists(METADATA_PATH):
            _METADATA = joblib.load(METADATA_PATH)
        else:
            _METADATA = {"model_name": "RandomForestClassifier"}
        logger.info(f"Model successfully loaded from {MODEL_PATH}")
        return _MODEL, _METADATA
    except Exception as e:
        logger.error(f"Error loading model from {MODEL_PATH}: {e}")
        return None, None


def get_model_metrics() -> dict:
    """Returns the actual training metrics saved in model metadata."""
    _, metadata = load_model()
    if metadata and "metrics" in metadata:
        return metadata["metrics"]
    return None


def predict_url(raw_url: str) -> dict:
    """
    Extracts URL-only security features and classifies the submitted URL.
    Returns:
    - verdict: Exactly "Safe" or "Unsafe"
    - confidence: Actual Random Forest model probability (%)
    - probabilities: Dict with safe and unsafe probabilities
    - features: Extracted feature dictionary
    - indicators: Security warning flags
    - is_trained: True if using trained model
    """
    feature_dict = extract_feature_dict(raw_url)
    indicators = get_suspicious_indicators_list(feature_dict)
    feature_vector = extract_features_vector(raw_url)

    model, metadata = load_model()

    if model is None:
        # If model is not yet trained, execute baseline heuristic with clear notice
        logger.warning("Model not trained yet. Executing baseline heuristic classification.")
        heuristic_score = 0
        if feature_dict.get("is_ip_address"): heuristic_score += 40
        if feature_dict.get("has_at_symbol"): heuristic_score += 35
        if feature_dict.get("has_suspicious_keywords"): heuristic_score += 30
        if feature_dict.get("is_suspicious_tld"): heuristic_score += 25
        if feature_dict.get("count_encoded_chars", 0) > 2: heuristic_score += 20
        if feature_dict.get("is_shortened_url"): heuristic_score += 15

        if heuristic_score >= 30:
            verdict = "Unsafe"
            prob_unsafe = min(95.0, 50.0 + heuristic_score * 0.5)
            prob_safe = 100.0 - prob_unsafe
            confidence = prob_unsafe
            is_safe = False
        else:
            verdict = "Safe"
            prob_safe = 80.0
            prob_unsafe = 20.0
            confidence = prob_safe
            is_safe = True

        return {
            "verdict": verdict,
            "prediction": verdict,
            "is_safe": is_safe,
            "is_malicious": not is_safe,
            "confidence": round(confidence, 2),
            "probabilities": {
                "safe": round(prob_safe, 2),
                "unsafe": round(prob_unsafe, 2),
                "legitimate": round(prob_safe, 2),
                "malicious": round(prob_unsafe, 2)
            },
            "features": feature_dict,
            "indicators": indicators,
            "is_trained": False,
            "model_status": "Untrained / Awaiting Dataset (Run train_model.py)",
            "decision_threshold": DECISION_THRESHOLD
        }

    # Run ML Model Inference
    features_array = np.array([feature_vector], dtype=np.float32)
    
    # In trained Random Forest:
    # classes_ = [0, 1] where 0 = Phishing (Unsafe), 1 = Legitimate (Safe)
    if hasattr(model, "predict_proba"):
        prob = model.predict_proba(features_array)[0]
        # prob[0] is Class 0 (Unsafe / Phishing)
        # prob[1] is Class 1 (Safe / Legitimate)
        prob_unsafe = float(prob[0]) * 100.0
        prob_safe = float(prob[1]) * 100.0
    else:
        pred = model.predict(features_array)[0]
        if pred == 1:
            prob_safe = 100.0
            prob_unsafe = 0.0
        else:
            prob_safe = 0.0
            prob_unsafe = 100.0

    # Apply Fixed Documented Decision Threshold:
    # prob_safe >= 50.0% -> "Safe", else "Unsafe"
    if prob_safe >= (DECISION_THRESHOLD * 100.0):
        verdict = "Safe"
        confidence = prob_safe
        is_safe = True
    else:
        verdict = "Unsafe"
        confidence = prob_unsafe
        is_safe = False

    return {
        "verdict": verdict,
        "prediction": verdict,
        "is_safe": is_safe,
        "is_malicious": not is_safe,
        "confidence": round(confidence, 2),
        "probabilities": {
            "safe": round(prob_safe, 2),
            "unsafe": round(prob_unsafe, 2),
            "legitimate": round(prob_safe, 2),
            "malicious": round(prob_unsafe, 2)
        },
        "features": feature_dict,
        "indicators": indicators,
        "is_trained": True,
        "model_status": "Trained RandomForestClassifier",
        "decision_threshold": DECISION_THRESHOLD,
        "model_classes": [str(c) for c in getattr(model, "classes_", [])]
    }
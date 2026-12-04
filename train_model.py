"""
====================================================================
MACHINE LEARNING TRAINING PIPELINE
Model: Random Forest Classifier
Task: Defensive Malicious / Phishing URL Classification
====================================================================
This script:
1. Locates and loads the dataset CSV from data/ or command-line path.
2. Auto-detects URL and label columns.
3. Cleans invalid/missing entries.
4. Extracts URL security features using the shared feature extractor.
5. Splits dataset into 80% train / 20% test sets (stratified).
6. Trains a RandomForestClassifier with reproducible random_state.
7. Evaluates real metrics: Accuracy, Precision, Recall, F1 Score, Confusion Matrix.
8. Saves the trained model to models/url_classifier.pkl and metadata to models/feature_metadata.pkl.
"""

import os
import sys
import time
import argparse
import joblib
import numpy as np
import pandas as pd
from datetime import datetime
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

# Add parent directory to sys.path to import utils
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from utils.feature_extractor import extract_features_vector, FEATURE_NAMES

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
MODELS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
MODEL_FILE = os.path.join(MODELS_DIR, "url_classifier.pkl")
METADATA_FILE = os.path.join(MODELS_DIR, "feature_metadata.pkl")


def find_dataset_file(custom_path=None) -> str:
    """Finds the dataset file in the data/ directory or custom argument path."""
    if custom_path and os.path.exists(custom_path):
        return custom_path

    # Common candidate filenames in data/
    candidates = [
        os.path.join(DATA_DIR, "dataset.csv"),
        os.path.join(DATA_DIR, "PhiUSIIL_Phishing_URL_Dataset.csv"),
        os.path.join(DATA_DIR, "phishing_dataset.csv"),
        os.path.join(DATA_DIR, "urldata.csv"),
        os.path.join(DATA_DIR, "malicious_phishing.csv")
    ]

    for path in candidates:
        if os.path.exists(path):
            return path

    # Scan data/ for any .csv file
    if os.path.exists(DATA_DIR):
        for f in os.listdir(DATA_DIR):
            if f.endswith(".csv"):
                return os.path.join(DATA_DIR, f)

    return None


def detect_columns(df: pd.DataFrame):
    """Automatically detects the URL column and target label column in the dataframe."""
    url_col = None
    label_col = None

    url_candidates = ["url", "URL", "Url", "website", "Domain", "domain", "phishing_url", "link", "web_address", "urls"]
    label_candidates = ["label", "target", "status", "Class", "result", "is_phishing", "type", "category", "legitimate", "phishing", "Label", "Target", "Status"]

    for col in df.columns:
        if col in url_candidates or col.lower() in [c.lower() for c in url_candidates]:
            url_col = col
            break

    for col in df.columns:
        if col in label_candidates or col.lower() in [c.lower() for c in label_candidates]:
            label_col = col
            break

    # If not found by name, inspect sample column types
    if not url_col:
        for col in df.columns:
            sample_val = str(df[col].dropna().iloc[0]) if len(df[col].dropna()) > 0 else ""
            if "http" in sample_val or ".com" in sample_val or "/" in sample_val:
                url_col = col
                break

    if not label_col:
        for col in df.columns:
            if col != url_col:
                unique_vals = df[col].nunique()
                if unique_vals in [2, 3, 4]:
                    label_col = col
                    break

    return url_col, label_col


def standardize_labels(y_raw: pd.Series) -> np.ndarray:
    """
    Standardizes labels to binary integers matching PhiUSIIL:
    Class 0 = Unsafe (Phishing / Malicious)
    Class 1 = Safe (Legitimate / Benign)
    """
    y_str = y_raw.astype(str).str.strip().str.lower()
    unique_vals = set(y_str.unique())
    
    # If already 0 and 1 (as in PhiUSIIL: 1 = Legitimate, 0 = Phishing)
    if unique_vals.issubset({"0", "1"}):
        return y_str.astype(int).values

    # Mapping dictionaries for other text datasets
    mapping = {
        "legitimate": 1, "benign": 1, "good": 1, "safe": 1, "normal": 1,
        "phishing": 0, "malicious": 0, "bad": 0, "unsafe": 0, "defacement": 0, "malware": 0
    }

    if unique_vals.issubset({"0", "1", "0.0", "1.0"}):
        return y_raw.astype(int).values

    y_converted = []
    for val in y_str:
        if val in mapping:
            y_converted.append(mapping[val])
        else:
            y_converted.append(0 if "phish" in val or "mal" in val or "bad" in val else 1)

    return np.array(y_converted, dtype=int)



def train(dataset_path=None, sample_limit=None):
    """Executes the full model training and evaluation pipeline."""
    print("=" * 70)
    print("  CYBERSECURITY MALICIOUS URL DETECTION - MODEL TRAINING PIPELINE")
    print("=" * 70)

    # 1. Locate Dataset
    csv_path = find_dataset_file(dataset_path)

    if not csv_path or not os.path.exists(csv_path):
        print("\n[!] NO DATASET FOUND in 'data/' directory.")
        print("-" * 70)
        print("Please place your CSV dataset in the 'data/' folder:")
        print("  -> Expected location: data/dataset.csv")
        print("\nRecommended Datasets:")
        print("  1. PhiUSIIL Phishing URL Dataset (UCI / Kaggle / Mendeley Data)")
        print("  2. Phishing Websites Dataset (UCI ML Repository)")
        print("\nExpected CSV Format:")
        print("  - A column containing URL strings (e.g. 'url', 'URL', 'website')")
        print("  - A target label column (e.g. 'label', 'status', 'is_phishing', 'Class')")
        print("\nAfter adding the file, run:")
        print("  python train_model.py")
        print("=" * 70)
        return False

    print(f"\n[+] Found dataset: {csv_path}")
    print("[*] Loading CSV file into memory...")

    # 2. Load Dataset
    try:
        df = pd.read_csv(csv_path, low_memory=False)
        print(f"[+] Successfully loaded {len(df):,} total records from CSV.")
    except Exception as e:
        print(f"[!] Error reading CSV file: {e}")
        return False

    # 3. Detect Columns
    url_col, label_col = detect_columns(df)
    if not url_col or not label_col:
        print(f"[!] Could not automatically detect URL and Label columns.")
        print(f"    Available columns: {list(df.columns)}")
        return False

    print(f"[+] Detected URL column  : '{url_col}'")
    print(f"[+] Detected Label column: '{label_col}'")

    # 4. Clean Data
    df_clean = df[[url_col, label_col]].dropna().copy()
    df_clean = df_clean[df_clean[url_col].astype(str).str.strip().str.len() > 3]
    df_clean = df_clean.drop_duplicates(subset=[url_col])

    # Optional subsample for faster training if dataset is massive (e.g., > 100k)
    if sample_limit and len(df_clean) > sample_limit:
        print(f"[*] Subsampling dataset to {sample_limit:,} rows for rapid training...")
        df_clean = df_clean.sample(n=sample_limit, random_state=42)

    total_rows = len(df_clean)
    print(f"[+] Cleaned dataset: {total_rows:,} unique valid URL samples.")

    # 5. Standardize Labels (PhiUSIIL: 1 = Safe / Legitimate, 0 = Unsafe / Phishing)
    y = standardize_labels(df_clean[label_col])
    safe_count = int(np.sum(y == 1))
    unsafe_count = int(np.sum(y == 0))
    print(f"    - Safe / Legitimate URLs (Class 1)   : {safe_count:,} ({safe_count/total_rows*100:.1f}%)")
    print(f"    - Unsafe / Phishing URLs (Class 0)   : {unsafe_count:,} ({unsafe_count/total_rows*100:.1f}%)")

    # 6. Extract URL Features
    print(f"\n[*] Extracting {len(FEATURE_NAMES)} security features per URL...")
    start_feat = time.time()
    
    urls_list = df_clean[url_col].astype(str).tolist()
    feature_matrix = []
    
    # Batch processing with progress indicator
    report_interval = max(1000, total_rows // 10)
    for i, u in enumerate(urls_list):
        feature_matrix.append(extract_features_vector(u))
        if (i + 1) % report_interval == 0 or (i + 1) == total_rows:
            pct = ((i + 1) / total_rows) * 100
            print(f"    -> Extracted features for {i + 1:,} / {total_rows:,} URLs ({pct:.1f}%)")

    X = np.array(feature_matrix, dtype=np.float32)
    feat_time = time.time() - start_feat
    print(f"[+] Feature extraction completed in {feat_time:.2f} seconds.")

    # 7. Train / Test Split
    print("\n[*] Splitting dataset (80% Train, 20% Test) with stratified sampling...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    print(f"    - Training set size: {len(X_train):,} samples")
    print(f"    - Testing set size : {len(X_test):,} samples")

    # 8. Train Random Forest Classifier
    print("\n[*] Training Random Forest Classifier...")
    print("    - Hyperparameters: n_estimators=100, max_depth=20, random_state=42, n_jobs=-1")
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced"
    )
    start_train = time.time()
    rf_model.fit(X_train, y_train)
    train_duration = time.time() - start_train
    print(f"[+] Model training completed in {train_duration:.2f} seconds.")

    # 9. Evaluate Model on Test Set
    print("\n[*] Evaluating model performance on test set (20% unseen data)...")
    y_pred = rf_model.predict(X_test)
    
    acc = float(accuracy_score(y_test, y_pred)) * 100.0
    prec = float(precision_score(y_test, y_pred, zero_division=0)) * 100.0
    rec = float(recall_score(y_test, y_pred, zero_division=0)) * 100.0
    f1 = float(f1_score(y_test, y_pred, zero_division=0)) * 100.0
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()

    # Display real calculated metrics
    print("\n" + "=" * 70)
    print("               ACTUAL MODEL EVALUATION METRICS")
    print("=" * 70)
    print(f"  Accuracy Score  : {acc:.2f}%")
    print(f"  Precision Score : {prec:.2f}%")
    print(f"  Recall Score    : {rec:.2f}%")
    print(f"  F1 Score        : {f1:.2f}%")
    print("-" * 70)
    print("  Confusion Matrix:")
    print(f"    True Negatives  (Unsafe Class 0 Correct) : {tn:,}")
    print(f"    False Positives (Unsafe as Safe)        : {fp:,}")
    print(f"    False Negatives (Safe as Unsafe)        : {fn:,}")
    print(f"    True Positives  (Safe Class 1 Correct)   : {tp:,}")
    print("-" * 70)
    print("\nClassification Report:\n")
    print(classification_report(y_test, y_pred, target_names=["Unsafe (0)", "Safe (1)"]))
    print("=" * 70)

    # 10. Save Model and Metadata
    os.makedirs(MODELS_DIR, exist_ok=True)
    
    print(f"\n[*] Saving trained model to: {MODEL_FILE}")
    joblib.dump(rf_model, MODEL_FILE)

    metadata = {
        "model_name": "RandomForestClassifier",
        "trained_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "dataset_file": os.path.basename(csv_path),
        "total_samples": int(total_rows),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "feature_names": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES),
        "classes": ["Legitimate", "Malicious / Phishing"],
        "metrics": {
            "accuracy": round(acc, 2),
            "precision": round(prec, 2),
            "recall": round(rec, 2),
            "f1_score": round(f1, 2),
            "confusion_matrix": {
                "tn": int(tn),
                "fp": int(fp),
                "fn": int(fn),
                "tp": int(tp)
            }
        }
    }

    print(f"[*] Saving feature metadata to: {METADATA_FILE}")
    joblib.dump(metadata, METADATA_FILE)

    print("\n[+] Training pipeline complete! The model is ready for inference.")
    print("=" * 70)
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train Random Forest URL Classifier")
    parser.add_argument("--dataset", type=str, default=None, help="Path to custom CSV dataset")
    parser.add_argument("--sample", type=int, default=None, help="Max sample size for rapid training")
    args = parser.parse_args()

    train(dataset_path=args.dataset, sample_limit=args.sample)

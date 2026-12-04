# CYBERDEFENSE AI: Generative AI-Powered Malicious URL Detection & Threat Analysis System

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-green.svg)](https://flask.palletsprojects.com/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Random%20Forest-orange.svg)](https://scikit-learn.org/)
[![Google Gemini AI](https://img.shields.io/badge/GenAI-Google%20Gemini-purple.svg)](https://ai.google.dev/)
[![MySQL](https://img.shields.io/badge/Database-MySQL%20%26%20SQLite%20Fallback-blue.svg)](https://www.mysql.com/)

A production-style, defensive cybersecurity web application that combines a **Random Forest Machine Learning Classifier**, **Statistical Feature Engineering (29 indicators)**, and **Google Gemini Generative AI** to deliver real-time malicious/phishing URL detection, brand impersonation and typosquatting discovery, and explainable threat intelligence.

---

## 1. System Overview & Core Capabilities

When a user submits ANY URL into the Scanner:
1. **Exact URL Analysis**: The exact URL string is sent to **Google Gemini Generative AI** to analyze semantic and brand patterns.
2. **Brand Impersonation & Typosquatting Detection**: Identifies whether the URL is imitating a known brand or platform (e.g., `https://amaazon.com/login` imitating **Amazon**, `paypa1.com` imitating **PayPal**, Microsoft, Apple, Google, Netflix, Chase, etc.) across ANY brand.
3. **Critical Rule on HTTPS**: The system enforces that **HTTPS alone does NOT guarantee safety** (HTTPS only provides encrypted transit; threat actors regularly obtain free SSL certificates for phishing domains).
4. **Strict JSON AI Response**: Google Gemini returns structured cybersecurity telemetry:
   - `classification`: `SAFE` | `SUSPICIOUS` | `MALICIOUS`
   - `risk_score`: `0–100`
   - `confidence`: `0–100%`
   - `likely_platform`: `"None"` or identified platform name (e.g., `"Amazon"`)
   - `threat_type`: Identified category (e.g., `"Possible Typosquatting / Brand Impersonation"`)
   - `suspicious_patterns`: List of exact suspicious patterns detected
   - `evidence`: Technical evidence supporting the identification
   - `recommendation`: Short defensive recommendation
5. **Multi-Engine Evidence Fusion**: Synthesizes the independent outputs of the **Machine Learning Classifier** and **Gemini AI** into a unified Final Risk Score (0–100) and Risk Tier (**Low**, **Medium**, **High**, **Critical Risk**) without blindly averaging scores.
6. **Persistent Threat Logging**: Persists all scan records into **MySQL** (`malcious_url_db`) with auto-switching to **SQLite** (`data/scan_history.sqlite3`) if MySQL is offline.
7. **Strictly Defensive**: Operates purely on lexical, structural, and semantic string analysis—**never visits, crawls, or opens remote URLs**.

---

## 2. Multi-Engine Architecture & Workflow

```mermaid
flowchart TD
    User([User / Web Browser]) -->|Submit Exact URL| FlaskApp[Flask Web Backend: app.py]
    
    subgraph Feature Extraction Layer
        FlaskApp --> Extractor[utils/feature_extractor.py]
        Extractor -->|Extract 29 Indicators| FeatureVector[Numerical Vector & Dict]
    end
    
    subgraph Machine Learning Engine
        FeatureVector --> RFModel[Random Forest Classifier: models/url_classifier.pkl]
        RFModel -->|Classification & Probabilities| MLOutput[ML Prediction: Legitimate / Phishing, Confidence %]
    end
    
    subgraph Google Gemini AI Intelligence
        FlaskApp -->|Send Exact URL String| GeminiAPI[utils/gemini_analyzer.py: Google Gemini AI]
        GeminiAPI -.->|If API key missing or offline| HeuristicFallback[Rule-Based Typosquatting & Brand Engine]
        GeminiAPI --> GeminiOutput[Strict JSON: Classification, Brand, Threat Type, Patterns, Evidence]
        HeuristicFallback --> GeminiOutput
    end
    
    subgraph Multi-Engine Synthesis Layer
        MLOutput & GeminiOutput & FeatureVector --> RiskEngine[utils/risk_scoring.py]
        RiskEngine -->|Contextual Evidence Fusion| FinalAssessment[Final Risk Score: 0-100 & Risk Tier]
    end
    
    subgraph Persistent Database
        FinalAssessment --> DBManager[utils/database.py]
        DBManager -->|Primary Connector| MySQL[(MySQL Database: malcious_url_db)]
        DBManager -.->|Auto-Switch Fallback| SQLite[(SQLite: scan_history.sqlite3)]
    end
    
    FinalAssessment --> ResultPage([Rendered Scan Report / Analytics Dashboard])
```

---

## 3. Project Directory Structure

```
01/
├── app.py                      # Flask main application & REST API routes (/scan, /dashboard, /history, /api)
├── train_model.py              # ML training, automated column detection, feature extraction, evaluation pipeline
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variables template
├── .gitignore                  # Git exclusion rules (prevents committing secrets & models)
├── init_db.sql                 # MySQL schema initialization script with brand fields
├── README.md                   # Complete academic documentation and viva review guide
│
├── models/                     # Saved model artifacts (generated by train_model.py)
│   ├── url_classifier.pkl      # Trained Random Forest classifier
│   └── feature_metadata.pkl    # Feature names, metadata & real evaluation metrics
│
├── data/                       # Dataset directory
│   ├── dataset.csv             # Training dataset (e.g. PhiUSIIL Phishing URL Dataset)
│   └── scan_history.sqlite3    # Local SQLite database (development fallback)
│
├── utils/                      # Modular backend packages
│   ├── __init__.py
│   ├── feature_extractor.py    # 29 lexical, structural, and heuristic URL features
│   ├── ml_model.py             # Random Forest inference wrapper & confidence calculator
│   ├── gemini_analyzer.py      # Google Gemini API integration with strict JSON & brand detection
│   ├── risk_scoring.py         # Multi-engine synthesized risk scoring (0-100) & threat tiers
│   └── database.py             # MySQL connector with SQLite fallback & parameterized queries
│
├── templates/                  # Jinja2 HTML templates
│   ├── base.html               # Shared dark cybersecurity layout & navigation
│   ├── index.html              # Scanner page with live test sample quick picks
│   ├── result.html             # Detailed scan report with Gemini AI URL Security Analysis
│   ├── dashboard.html          # Analytics dashboard, real ML metrics & Chart.js graph
│   ├── history.html            # Scan history table with search, filter & CSV/JSON export
│   └── error.html              # Cyber-themed error page
│
├── static/                     # Static assets
│   ├── css/
│   │   └── style.css           # High-tech dark cybersecurity theme (Neon Cyan, Emerald, Amber, Crimson)
│   └── js/
│       └── script.js           # Interactivity, search filter, export & Chart.js setup
│
├── logs/                       # Application logs
│   └── app.log                 # Technical operation & security scan log
│
└── tests/                      # Automated test suite
    └── test_system.py          # 18 unit and integration tests
```

---

## 4. Setup & Configuration (Windows / VS Code)

### Step 1: Open Terminal & Activate Virtual Environment
```powershell
cd "c:\Users\pavit\OneDrive\Desktop - Copy\Desktop\01"
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### Step 2: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 3: Configure Environment Variables
Copy `.env.example` to `.env`:
```powershell
Copy-Item .env.example .env
```

Open `.env` and set your configuration:
```ini
# Google Gemini API Key
GEMINI_API_KEY=YOUR_GEMINI_API_KEY
GEMINI_MODEL=gemini-2.5-flash

# Primary Database (MySQL) Configuration
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=root
DB_PASSWORD=YOUR_DB_PASSWORD
DB_NAME=malcious_url_db

# Flask Application Settings
FLASK_ENV=development
FLASK_DEBUG=True
SECRET_KEY=cybersecurity_threat_intel_secret_key_2026
PORT=5000
```

> [!NOTE]
> If `GEMINI_API_KEY` is not configured or network access is offline, the application seamlessly activates an intelligent **Heuristic Rule-Based Fallback Engine** that detects brand typosquatting, raw IP hosts, and suspicious indicators without crashing.

---

## 5. Machine Learning Model Training (Optional)

Place your real dataset CSV in `data/dataset.csv` (e.g. [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)) and run:
```powershell
python train_model.py
```

The pipeline will:
1. Auto-detect URL and label columns.
2. Clean and vectorize 29 features using `utils.feature_extractor`.
3. Split data 80% train / 20% test (stratified).
4. Train `RandomForestClassifier`.
5. Calculate real metrics: **Accuracy, Precision, Recall, F1 Score, Confusion Matrix**.
6. Save model to `models/url_classifier.pkl` and `models/feature_metadata.pkl`.

---

## 6. Running the Application & Test Suite

### Run Automated Tests (18 Tests)
```powershell
python -m unittest tests/test_system.py
```

### Start Flask Server
```powershell
python app.py
```
Open your browser at: **`http://127.0.0.1:5000`**

---

## 7. Demonstration Test Cases

| Category | Example URL | ML Classification | Gemini Assessment | Likely Platform | Final Risk Tier |
|---|---|---|---|---|---|
| **HTTPS Typosquatting** | `https://amaazon.com/login` | Legitimate / Phishing | `SUSPICIOUS` | **Amazon** | **High / Critical Risk** |
| **Homoglyph & TLD Abuse** | `http://paypa1-security-verification.tk/auth/login` | Malicious / Phishing | `MALICIOUS` | **PayPal** | **Critical Risk** |
| **Benign HTTPS** | `https://github.com/security/defensive-tools` | Legitimate | `SAFE` | None | **Low Risk** |
| **Raw IP Host** | `http://192.168.1.100/admin/update.php?token=xyz982` | Malicious / Phishing | `MALICIOUS` | None | **High / Critical Risk** |
| **URL Shortener** | `https://bit.ly/3xZ9secure-banking-portal` | Malicious / Phishing | `SUSPICIOUS` | None | **High Risk** |
| **Hex-Encoded Payload** | `http://appleid.verify-support-account.xyz/index.php?user=%75%73%65%72` | Malicious / Phishing | `MALICIOUS` | **Apple** | **Critical Risk** |

---

## 8. REST API Endpoints

### 1. Scan URL API (`GET` or `POST /api/scan`)
- **Query Parameter**: `?url=<URL>` or JSON body `{"url": "..."}`
- **JSON Response**:
```json
{
  "status": "success",
  "scan_id": 1,
  "url": "https://amaazon.com/login",
  "ml_evaluation": {
    "classification": "Legitimate",
    "confidence_percent": 75.0,
    "is_trained": true,
    "model_status": "Trained RandomForestClassifier"
  },
  "gemini_evaluation": {
    "classification": "SUSPICIOUS",
    "risk_score": 82,
    "confidence": 91,
    "likely_platform": "Amazon",
    "threat_type": "Possible Typosquatting / Brand Impersonation",
    "suspicious_patterns": [
      "Domain closely resembles amazon.com",
      "Additional character inserted into brand name",
      "Login-related authentication path"
    ],
    "evidence": [
      "Levenshtein distance of 1 from registered domain amazon.com",
      "Deceptive domain structure mimicking e-commerce authentication portal"
    ],
    "recommendation": "Do not enter passwords or payment credentials on this unverified domain.",
    "source": "Google Gemini (gemini-2.5-flash)"
  },
  "final_risk_assessment": {
    "score": 80,
    "level": "Critical Risk",
    "has_brand_impersonation": true
  }
}
```

### 2. Analytics Statistics API (`GET /api/stats`)
- Returns scan counts, legitimate count, malicious count, brand spoof detections, and database backend info.

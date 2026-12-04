"""
Database Layer for Malicious URL Detection & Threat Analysis System.
Primary Database: MySQL (malcious_url_db).
Development Fallback: SQLite (data/scan_history.sqlite3) if MySQL service is unavailable.
All queries strictly use parameterized SQL to guarantee SQL Injection protection.
"""

import os
import json
import sqlite3
import logging
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# Database Configuration from environment
DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "malcious_url_db")

SQLITE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "scan_history.sqlite3")

# Track active database backend mode
_ACTIVE_BACKEND = "UNKNOWN"

ALL_COLUMNS = [
    "id", "url", "prediction", "confidence", "gemini_classification", 
    "gemini_risk_score", "gemini_confidence", "likely_platform", "threat_type",
    "risk_score", "risk_level", "threat_summary", "suspicious_indicators", 
    "evidence", "recommendations", "ai_analysis_source", "gemini_available", "scanned_at"
]



def get_mysql_connection(include_db=True):
    """Attempts to establish a connection to the primary MySQL database."""
    import mysql.connector
    config = {
        "host": DB_HOST,
        "port": DB_PORT,
        "user": DB_USER,
        "password": DB_PASSWORD,
        "connect_timeout": 3
    }
    if include_db:
        config["database"] = DB_NAME
    return mysql.connector.connect(**config)


def get_sqlite_connection():
    """Establishes connection to the local SQLite fallback database."""
    os.makedirs(os.path.dirname(SQLITE_PATH), exist_ok=True)
    conn = sqlite3.connect(SQLITE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """
    Initializes the database schema.
    Attempts MySQL first (creating database if needed). If MySQL is unreachable,
    initializes SQLite fallback.
    """
    global _ACTIVE_BACKEND

    # 1. Try MySQL Primary
    try:
        conn_root = get_mysql_connection(include_db=False)
        cursor_root = conn_root.cursor()
        cursor_root.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
        cursor_root.close()
        conn_root.close()

        conn = get_mysql_connection(include_db=True)
        cursor = conn.cursor()
        create_table_query = """
        CREATE TABLE IF NOT EXISTS scan_history (
            id INT AUTO_INCREMENT PRIMARY KEY,
            url TEXT NOT NULL,
            prediction VARCHAR(50) NOT NULL,
            confidence DECIMAL(5, 2) NOT NULL,
            gemini_classification VARCHAR(30) DEFAULT 'SUSPICIOUS',
            gemini_risk_score INT DEFAULT 50,
            gemini_confidence INT DEFAULT 80,
            likely_platform VARCHAR(100) DEFAULT 'None',
            threat_type VARCHAR(150) DEFAULT 'None',
            risk_score INT NOT NULL,
            risk_level VARCHAR(30) NOT NULL,
            threat_summary TEXT,
            suspicious_indicators JSON,
            evidence JSON,
            recommendations JSON,
            ai_analysis_source VARCHAR(100) DEFAULT 'Google Gemini',
            gemini_available TINYINT(1) DEFAULT 1,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_prediction (prediction),
            INDEX idx_gemini_class (gemini_classification),
            INDEX idx_likely_platform (likely_platform),
            INDEX idx_risk_level (risk_level),
            INDEX idx_scanned_at (scanned_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """
        cursor.execute(create_table_query)

        # Ensure new columns exist if table was created in older schema
        for col, col_type in [
            ("gemini_classification", "VARCHAR(30) DEFAULT 'SUSPICIOUS'"),
            ("gemini_risk_score", "INT DEFAULT 50"),
            ("gemini_confidence", "INT DEFAULT 80"),
            ("likely_platform", "VARCHAR(100) DEFAULT 'None'"),
            ("threat_type", "VARCHAR(150) DEFAULT 'None'"),
            ("evidence", "JSON"),
            ("gemini_available", "TINYINT(1) DEFAULT 1")
        ]:
            try:
                cursor.execute(f"ALTER TABLE scan_history ADD COLUMN {col} {col_type};")
            except Exception:
                pass

        conn.commit()
        cursor.close()
        conn.close()

        _ACTIVE_BACKEND = "MySQL (Primary)"
        logger.info(f"Database initialized successfully using PRIMARY backend: MySQL ({DB_HOST}:{DB_PORT}/{DB_NAME})")
        return True

    except Exception as e_mysql:
        logger.warning(f"Primary MySQL connection not available ({e_mysql}). Activating SQLite development fallback.")
        
        # 2. Fallback to SQLite
        try:
            conn = get_sqlite_connection()
            cursor = conn.cursor()
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                gemini_classification TEXT DEFAULT 'SUSPICIOUS',
                gemini_risk_score INTEGER DEFAULT 50,
                gemini_confidence INTEGER DEFAULT 80,
                likely_platform TEXT DEFAULT 'None',
                threat_type TEXT DEFAULT 'None',
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                threat_summary TEXT,
                suspicious_indicators TEXT,
                evidence TEXT,
                recommendations TEXT,
                ai_analysis_source TEXT DEFAULT 'Google Gemini',
                gemini_available INTEGER DEFAULT 1,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # Ensure new columns in SQLite if table already exists
            cursor.execute("PRAGMA table_info(scan_history);")
            existing_cols = [row[1] for row in cursor.fetchall()]
            
            for col, col_type in [
                ("gemini_classification", "TEXT DEFAULT 'SUSPICIOUS'"),
                ("gemini_risk_score", "INTEGER DEFAULT 50"),
                ("gemini_confidence", "INTEGER DEFAULT 80"),
                ("likely_platform", "TEXT DEFAULT 'None'"),
                ("threat_type", "TEXT DEFAULT 'None'"),
                ("evidence", "TEXT"),
                ("ai_analysis_source", "TEXT DEFAULT 'Google Gemini'"),
                ("gemini_available", "INTEGER DEFAULT 1")
            ]:
                if col not in existing_cols:
                    try:
                        cursor.execute(f"ALTER TABLE scan_history ADD COLUMN {col} {col_type};")
                    except Exception:
                        pass

            conn.commit()
            conn.close()

            _ACTIVE_BACKEND = "SQLite (Development Fallback)"
            logger.info(f"Database initialized successfully using FALLBACK backend: SQLite ({SQLITE_PATH})")
            return True

        except Exception as e_sqlite:
            logger.error(f"Fatal error initializing fallback SQLite database: {e_sqlite}")
            _ACTIVE_BACKEND = "Unavailable"
            return False


def get_active_db_type() -> str:
    """Returns human-readable name of active database backend."""
    global _ACTIVE_BACKEND
    if _ACTIVE_BACKEND == "UNKNOWN":
        init_db()
    return _ACTIVE_BACKEND


def insert_scan(scan_data: dict) -> int:
    """
    Inserts a completed scan record into the database using parameterized queries.
    Returns the inserted record's ID.
    """
    indicators_json = json.dumps(scan_data.get("suspicious_indicators", []))
    evidence_json = json.dumps(scan_data.get("evidence", []))
    recommendations_json = json.dumps(scan_data.get("recommendations", []))
    
    gemini_available = bool(scan_data.get("gemini_available", True))
    gemini_class = scan_data.get("gemini_classification") if gemini_available else None
    gemini_risk = scan_data.get("gemini_risk_score") if gemini_available else None
    gemini_conf = scan_data.get("gemini_confidence") if gemini_available else None
    likely_plat = scan_data.get("likely_platform") if gemini_available else None
    threat_typ = scan_data.get("threat_type") if gemini_available else None

    # Try MySQL first if active
    if "MySQL" in get_active_db_type():
        try:
            conn = get_mysql_connection(include_db=True)
            cursor = conn.cursor()
            query = """
            INSERT INTO scan_history 
            (url, prediction, confidence, gemini_classification, gemini_risk_score, gemini_confidence, 
             likely_platform, threat_type, risk_score, risk_level, threat_summary, suspicious_indicators, 
             evidence, recommendations, ai_analysis_source, gemini_available)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """
            params = (
                scan_data.get("url"),
                scan_data.get("prediction"),
                scan_data.get("confidence"),
                gemini_class,
                gemini_risk,
                gemini_conf,
                likely_plat,
                threat_typ,
                scan_data.get("risk_score"),
                scan_data.get("risk_level"),
                scan_data.get("threat_summary"),
                indicators_json,
                evidence_json,
                recommendations_json,
                scan_data.get("ai_analysis_source", "Google Gemini"),
                1 if gemini_available else 0
            )
            cursor.execute(query, params)
            conn.commit()
            inserted_id = cursor.lastrowid
            cursor.close()
            conn.close()
            return inserted_id
        except Exception as e:
            logger.error(f"MySQL insert failed ({e}), attempting fallback SQLite insertion.")

    # Fallback to SQLite
    try:
        conn = get_sqlite_connection()
        cursor = conn.cursor()
        query = """
        INSERT INTO scan_history 
        (url, prediction, confidence, gemini_classification, gemini_risk_score, gemini_confidence, 
         likely_platform, threat_type, risk_score, risk_level, threat_summary, suspicious_indicators, 
         evidence, recommendations, ai_analysis_source, gemini_available)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            scan_data.get("url"),
            scan_data.get("prediction"),
            scan_data.get("confidence"),
            gemini_class,
            gemini_risk,
            gemini_conf,
            likely_plat,
            threat_typ,
            scan_data.get("risk_score"),
            scan_data.get("risk_level"),
            scan_data.get("threat_summary"),
            indicators_json,
            evidence_json,
            recommendations_json,
            scan_data.get("ai_analysis_source", "Google Gemini"),
            1 if gemini_available else 0
        )
        cursor.execute(query, params)
        conn.commit()
        inserted_id = cursor.lastrowid
        conn.close()
        return inserted_id
    except Exception as e:
        logger.error(f"SQLite insert failed: {e}")
        return 0


def parse_row(row, columns) -> dict:
    """Safely parses a database row into a structured dictionary."""
    d = {}
    for i, col in enumerate(columns):
        val = row[i]
        d[col] = val

    # Parse JSON fields safely
    for field in ["suspicious_indicators", "evidence", "recommendations"]:
        if field in d and isinstance(d[field], str):
            try:
                d[field] = json.loads(d[field])
            except Exception:
                d[field] = [d[field]]
        elif field not in d or d[field] is None:
            d[field] = []

    # Defaults for new fields if null
    d.setdefault("gemini_classification", "SUSPICIOUS")
    d.setdefault("gemini_risk_score", d.get("risk_score", 50))
    d.setdefault("gemini_confidence", 80)
    d.setdefault("likely_platform", "None")
    d.setdefault("threat_type", "None")

    # Format scanned_at
    if "scanned_at" in d and d["scanned_at"]:
        if hasattr(d["scanned_at"], "strftime"):
            d["scanned_at_str"] = d["scanned_at"].strftime("%Y-%m-%d %H:%M:%S")
        else:
            d["scanned_at_str"] = str(d["scanned_at"])
    else:
        d["scanned_at_str"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return d


def get_all_scans(limit=100) -> list:
    """Retrieves previous scan records ordered by most recent."""
    scans = []
    
    if "MySQL" in get_active_db_type():
        try:
            conn = get_mysql_connection(include_db=True)
            cursor = conn.cursor()
            cols_str = ", ".join(ALL_COLUMNS)
            cursor.execute(f"SELECT {cols_str} FROM scan_history ORDER BY id DESC LIMIT %s", (limit,))
            columns = [col[0] for col in cursor.description]
            for row in cursor.fetchall():
                scans.append(parse_row(row, columns))
            cursor.close()
            conn.close()
            return scans
        except Exception as e:
            logger.error(f"MySQL get_all_scans failed: {e}")

    # Fallback to SQLite
    try:
        conn = get_sqlite_connection()
        cursor = conn.cursor()
        cols_str = ", ".join(ALL_COLUMNS)
        cursor.execute(f"SELECT {cols_str} FROM scan_history ORDER BY id DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        for row in rows:
            scans.append(parse_row(row, columns))
        conn.close()
        return scans
    except Exception as e:
        logger.error(f"SQLite get_all_scans failed: {e}")
        return []


def get_scan_by_id(scan_id: int) -> dict:
    """Retrieves a single scan record by ID."""
    if "MySQL" in get_active_db_type():
        try:
            conn = get_mysql_connection(include_db=True)
            cursor = conn.cursor()
            cols_str = ", ".join(ALL_COLUMNS)
            cursor.execute(f"SELECT {cols_str} FROM scan_history WHERE id = %s", (scan_id,))
            row = cursor.fetchone()
            if row:
                columns = [col[0] for col in cursor.description]
                res = parse_row(row, columns)
                cursor.close()
                conn.close()
                return res
            cursor.close()
            conn.close()
        except Exception as e:
            logger.error(f"MySQL get_scan_by_id failed: {e}")

    # Fallback SQLite
    try:
        conn = get_sqlite_connection()
        cursor = conn.cursor()
        cols_str = ", ".join(ALL_COLUMNS)
        cursor.execute(f"SELECT {cols_str} FROM scan_history WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        if row:
            columns = [col[0] for col in cursor.description]
            res = parse_row(row, columns)
            conn.close()
            return res
        conn.close()
    except Exception as e:
        logger.error(f"SQLite get_scan_by_id failed: {e}")
    
    return None


def get_statistics() -> dict:
    """
    Computes dashboard analytics metrics across all recorded scans.
    Normalizes legacy verdict strings (Legitimate/Malicious) to Safe/Unsafe.
    """
    stats = {
        "total_scans": 0,
        "safe_count": 0,
        "unsafe_count": 0,
        "legitimate_count": 0,
        "malicious_count": 0,
        "high_risk_count": 0,
        "critical_risk_count": 0,
        "impersonation_count": 0,
        "avg_risk_score": 0.0,
        "recent_scans": [],
        "db_backend": get_active_db_type()
    }

    scans = get_all_scans(limit=500)
    stats["total_scans"] = len(scans)

    if not scans:
        return stats

    total_score = 0
    for s in scans:
        pred = str(s.get("prediction", "")).lower()
        level = str(s.get("risk_level", "")).lower()
        score = int(s.get("risk_score", 0))
        platform = str(s.get("likely_platform", "None"))

        # Normalize: 'safe', 'legitimate', 'good', 'benign' -> Safe count
        if pred in ("safe", "legitimate", "good", "benign"):
            stats["safe_count"] += 1
        else:
            stats["unsafe_count"] += 1

        # Backward-compatible aliases for any code that reads these
        stats["legitimate_count"] = stats["safe_count"]
        stats["malicious_count"] = stats["unsafe_count"]

        if "critical" in level or score >= 75:
            stats["critical_risk_count"] += 1
            stats["high_risk_count"] += 1
        elif "high" in level or score >= 50:
            stats["high_risk_count"] += 1

        if platform not in ["None", "", "none"]:
            stats["impersonation_count"] += 1

        total_score += score

    stats["avg_risk_score"] = round(total_score / len(scans), 1) if scans else 0.0
    stats["recent_scans"] = scans[:10]

    return stats


def clear_history() -> bool:
    """Clears all scan history records."""
    success = False
    if "MySQL" in get_active_db_type():
        try:
            conn = get_mysql_connection(include_db=True)
            cursor = conn.cursor()
            cursor.execute("TRUNCATE TABLE scan_history;")
            conn.commit()
            cursor.close()
            conn.close()
            success = True
        except Exception as e:
            logger.error(f"MySQL clear_history failed: {e}")

    try:
        conn = get_sqlite_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scan_history;")
        conn.commit()
        conn.close()
        success = True
    except Exception as e:
        logger.error(f"SQLite clear_history failed: {e}")

    return success

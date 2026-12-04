-- ====================================================================
-- DATABASE INITIALIZATION SCRIPT FOR MALICIOUS URL DETECTION SYSTEM
-- Database Name: malcious_url_db
-- ====================================================================

CREATE DATABASE IF NOT EXISTS malcious_url_db
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE malcious_url_db;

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
    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_prediction (prediction),
    INDEX idx_gemini_class (gemini_classification),
    INDEX idx_likely_platform (likely_platform),
    INDEX idx_risk_level (risk_level),
    INDEX idx_scanned_at (scanned_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

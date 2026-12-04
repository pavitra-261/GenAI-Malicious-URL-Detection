"""
Feature Extractor Module for Malicious URL Detection.
Extracts lexical, structural, statistical, and heuristic security indicators from raw URLs.
Does NOT visit, fetch, or crawl the URL. Pure defensive string analysis.
"""

import re
import ipaddress
from urllib.parse import urlparse, parse_qs

# Deterministic list of features used by the Machine Learning model
FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "count_dots",
    "count_hyphens",
    "count_underscores",
    "count_slashes",
    "count_question_marks",
    "count_equals",
    "count_ampersands",
    "count_at_symbols",
    "count_percent",
    "count_special_chars",
    "count_digits",
    "count_letters",
    "digit_letter_ratio",
    "num_subdomains",
    "is_ip_address",
    "has_at_symbol",
    "has_suspicious_keywords",
    "is_https",
    "is_http",
    "is_shortened_url",
    "is_suspicious_tld",
    "num_query_params",
    "count_encoded_chars",
    "has_double_slash_in_path",
    "hostname_digit_count"
]

# Common URL Shortening domains
SHORTENING_SERVICES = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "goo.gl",
    "bitly.com", "tiny.cc", "rebrandly.com", "bl.ink", "shorturl.at", "cli.re",
    "qr.ae", "v.gd", "cutt.ly", "shorte.st", "adf.ly", "bc.vc", "rb.gy"
}

# Suspicious / High-Abuse TLDs frequently encountered in phishing campaigns
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "work", "loan", "click",
    "fit", "surf", "pw", "buzz", "club", "vip", "country", "stream",
    "gdn", "mom", "kim", "party", "science", "download", "racing"
}

# Suspicious keywords commonly abused in phishing, credential harvesting, and fraud
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update", "account",
    "banking", "secure", "security", "confirm", "confirmation", "password",
    "credential", "wallet", "paypal", "apple", "microsoft", "netflix", "support",
    "ebay", "amazon", "auth", "authorize", "billing", "recover", "authenticate",
    "validate", "suspended", "unlock", "service", "payment", "chase", "wellsfargo",
    "bankofamerica", "citi", "secure-login", "webscr", "cmd=_login"
]


def sanitize_url(url: str) -> str:
    """Safely normalizes and strips URL input."""
    if not isinstance(url, str):
        return ""
    url = url.strip()
    # Add scheme if missing for accurate urlparse parsing
    if url and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def is_ip_host(hostname: str) -> int:
    """Checks whether the hostname is an IPv4 or IPv6 address."""
    if not hostname:
        return 0
    # Strip port if present in hostname
    host_clean = hostname.split(":")[0].strip("[]")
    try:
        ipaddress.ip_address(host_clean)
        return 1
    except ValueError:
        pass
    
    # Check for hex or octal encoded IP format (e.g., 0x7f.0.0.1 or 2130706433)
    if re.match(r"^0x[0-9a-fA-F]+", host_clean) or (host_clean.isdigit() and int(host_clean) > 65535):
        return 1
    return 0


def count_subdomains(hostname: str) -> int:
    """Counts the number of subdomains in the hostname."""
    if not hostname or is_ip_host(hostname):
        return 0
    parts = hostname.split(".")
    # Remove common www prefix for cleaner counting
    if parts and parts[0] == "www":
        parts = parts[1:]
    # Domain + TLD usually takes at least 2 parts (or 3 for co.uk)
    return max(0, len(parts) - 2)


def extract_feature_dict(raw_url: str) -> dict:
    """
    Extracts comprehensive human-readable and structured dictionary of security features.
    Handles malformed or abnormal URLs safely without raising exceptions.
    """
    url = sanitize_url(raw_url)
    
    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse("")

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    scheme = parsed.scheme.lower() if parsed.scheme else ""

    # Character counts
    count_dots = url.count(".")
    count_hyphens = url.count("-")
    count_underscores = url.count("_")
    count_slashes = url.count("/")
    count_question_marks = url.count("?")
    count_equals = url.count("=")
    count_ampersands = url.count("&")
    count_at_symbols = url.count("@")
    count_percent = url.count("%")
    
    # Special characters (all non-alphanumeric, excluding standard delimiters in benign contexts)
    special_chars = re.findall(r"[^a-zA-Z0-9]", url)
    count_special_chars = len(special_chars)

    # Digits and letters
    digits = re.findall(r"\d", url)
    letters = re.findall(r"[a-zA-Z]", url)
    count_digits = len(digits)
    count_letters = len(letters)
    digit_letter_ratio = round(count_digits / (count_letters + 1e-6), 4)

    # Subdomains & Host structure
    num_subdomains = count_subdomains(hostname)
    ip_present = is_ip_host(hostname)
    has_at = 1 if count_at_symbols > 0 else 0

    # Suspicious keywords
    url_lower = url.lower()
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    has_suspicious_kw = 1 if len(matched_keywords) > 0 else 0

    # Scheme
    is_https = 1 if scheme == "https" else 0
    is_http = 1 if scheme == "http" else 0

    # URL Shortener check
    host_clean = hostname.lower()
    is_shortened = 1 if any(host_clean == svc or host_clean.endswith("." + svc) for svc in SHORTENING_SERVICES) else 0

    # Suspicious TLD check
    tld = hostname.split(".")[-1].lower() if "." in hostname else ""
    is_susp_tld = 1 if tld in SUSPICIOUS_TLDS else 0

    # Query Parameters
    try:
        num_query_params = len(parse_qs(query))
    except Exception:
        num_query_params = query.count("=")

    # Encoded characters (e.g. %20, %2f, %3a)
    count_encoded = len(re.findall(r"%[0-9a-fA-F]{2}", url))

    # Double slash in path (redirect evasion technique)
    has_double_slash_path = 1 if "//" in path else 0

    # Hostname digits
    hostname_digits = len(re.findall(r"\d", hostname))

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "count_dots": count_dots,
        "count_hyphens": count_hyphens,
        "count_underscores": count_underscores,
        "count_slashes": count_slashes,
        "count_question_marks": count_question_marks,
        "count_equals": count_equals,
        "count_ampersands": count_ampersands,
        "count_at_symbols": count_at_symbols,
        "count_percent": count_percent,
        "count_special_chars": count_special_chars,
        "count_digits": count_digits,
        "count_letters": count_letters,
        "digit_letter_ratio": digit_letter_ratio,
        "num_subdomains": num_subdomains,
        "is_ip_address": ip_present,
        "has_at_symbol": has_at,
        "has_suspicious_keywords": has_suspicious_kw,
        "matched_keywords": matched_keywords,
        "is_https": is_https,
        "is_http": is_http,
        "is_shortened_url": is_shortened,
        "is_suspicious_tld": is_susp_tld,
        "tld": tld,
        "num_query_params": num_query_params,
        "count_encoded_chars": count_encoded,
        "has_double_slash_in_path": has_double_slash_path,
        "hostname_digit_count": hostname_digits,
        "hostname": hostname,
        "scheme": scheme,
        "path": path,
        "query": query
    }


def extract_features_vector(raw_url: str) -> list:
    """
    Extracts numerical feature vector matching FEATURE_NAMES order for ML model prediction.
    """
    f = extract_feature_dict(raw_url)
    return [
        f["url_length"],
        f["hostname_length"],
        f["path_length"],
        f["query_length"],
        f["count_dots"],
        f["count_hyphens"],
        f["count_underscores"],
        f["count_slashes"],
        f["count_question_marks"],
        f["count_equals"],
        f["count_ampersands"],
        f["count_at_symbols"],
        f["count_percent"],
        f["count_special_chars"],
        f["count_digits"],
        f["count_letters"],
        f["digit_letter_ratio"],
        f["num_subdomains"],
        f["is_ip_address"],
        f["has_at_symbol"],
        f["has_suspicious_keywords"],
        f["is_https"],
        f["is_http"],
        f["is_shortened_url"],
        f["is_suspicious_tld"],
        f["num_query_params"],
        f["count_encoded_chars"],
        f["has_double_slash_in_path"],
        f["hostname_digit_count"]
    ]


def get_suspicious_indicators_list(features: dict) -> list:
    """
    Generates human-readable security warning flags from extracted features.
    """
    indicators = []

    if features.get("is_ip_address", 0) == 1:
        indicators.append("Hostname is a raw IP address (frequently used to bypass DNS reputation)")
    
    if features.get("has_at_symbol", 0) == 1:
        indicators.append("Contains '@' symbol in URL (credential embedding or browser spoofing attempt)")

    if features.get("is_shortened_url", 0) == 1:
        indicators.append("Uses a known URL shortening service (often used to obscure final landing destination)")

    if features.get("is_suspicious_tld", 0) == 1:
        tld = features.get("tld", "unknown")
        indicators.append(f"Utilizes high-abuse Top-Level Domain (.{tld}) commonly associated with phishing campaigns")

    if features.get("matched_keywords"):
        kws = ", ".join(features["matched_keywords"][:5])
        indicators.append(f"Suspicious authentication/banking keywords detected: [{kws}]")

    if features.get("has_double_slash_in_path", 0) == 1:
        indicators.append("Double slash ('//') observed inside URL path (possible redirection evasion)")

    if features.get("count_encoded_chars", 0) > 2:
        indicators.append(f"Contains multiple hex/URL-encoded characters ({features['count_encoded_chars']} occurrences)")

    if features.get("num_subdomains", 0) >= 3:
        indicators.append(f"Excessive number of subdomains ({features['num_subdomains']}), common in brand impersonation")

    if features.get("url_length", 0) > 100:
        indicators.append(f"Abnormally long URL string ({features['url_length']} characters)")

    if features.get("is_http", 0) == 1 and not features.get("is_https", 0):
        indicators.append("Insecure HTTP protocol (lacks SSL/TLS encryption)")

    if features.get("digit_letter_ratio", 0) > 0.4:
        indicators.append("High digit-to-letter ratio indicating possible machine-generated domain or payload")

    if not indicators:
        indicators.append("No prominent structural anomalies detected in URL syntax")

    return indicators


def validate_url_syntax(raw_url: str) -> tuple[bool, str, str]:
    """
    Validates syntactic URL input without fetching or crawling.
    Returns (is_valid: bool, sanitized_url: str, error_message: str).
    """
    if not raw_url or not isinstance(raw_url, str):
        return False, "", "URL cannot be empty"

    url = raw_url.strip()
    if not url:
        return False, "", "URL cannot be empty"

    if len(url) > 2048:
        return False, url, "URL exceeds maximum allowed length (2048 characters)"

    # Require protocol scheme
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        return False, url, "URL must include a valid protocol scheme (e.g., https:// or http://)"

    try:
        parsed = urlparse(url)
    except Exception as e:
        return False, url, f"Malformed URL: {e}"

    scheme = (parsed.scheme or "").lower()
    if scheme not in ["http", "https"]:
        return False, url, f"Unsupported URL protocol: '{scheme}'. Only HTTP and HTTPS are supported."

    netloc = parsed.netloc or ""
    if not netloc:
        return False, url, "URL must include a valid domain or IP address hostname"

    host = parsed.hostname or ""
    if not host:
        return False, url, "URL must include a non-empty hostname"

    # Check if host is valid IP
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True, url, ""
    except ValueError:
        pass

    # Check domain name characters and structure
    if " " in host or ".." in host or host.startswith(".") or host.endswith("."):
        return False, url, "Hostname contains invalid syntax or leading/trailing dots"

    parts = host.split(".")
    if len(parts) < 2 and host.lower() != "localhost":
        return False, url, "Hostname must contain a valid domain and top-level domain"

    for part in parts:
        if not part or not re.match(r"^[a-zA-Z0-9-]+$", part):
            return False, url, f"Hostname contains invalid label: '{part}'"
        if part.startswith("-") or part.endswith("-"):
            return False, url, f"Domain label cannot start or end with hyphen: '{part}'"

    return True, url, ""


def extract_url_components(url: str) -> dict:
    """
    Extracts generic URL structural components for any arbitrary URL.
    Returns: protocol, hostname, registered_domain, subdomain, tld, path, query, fragment, port.
    """
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
    except Exception:
        parsed = urlparse("")

    hostname = parsed.hostname or ""
    scheme = (parsed.scheme or "").lower()
    path = parsed.path or "/"
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    port = parsed.port

    parts = hostname.split(".") if hostname else []
    subdomain = ""
    registered_domain = hostname
    tld = ""

    two_part_tlds = {
        "co.uk", "gov.in", "org.in", "ac.uk", "nic.in", "res.in",
        "edu.au", "com.au", "co.jp", "com.br", "co.in", "net.in"
    }

    if len(parts) >= 3 and ".".join(parts[-2:]).lower() in two_part_tlds:
        tld = ".".join(parts[-2:])
        registered_domain = ".".join(parts[-3:])
        subdomain = ".".join(parts[:-3])
    elif len(parts) >= 2:
        tld = parts[-1]
        registered_domain = ".".join(parts[-2:])
        subdomain = ".".join(parts[:-2])
    elif len(parts) == 1:
        tld = ""
        registered_domain = parts[0]
        subdomain = ""

    return {
        "target_url": url,
        "protocol": scheme,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "subdomain": subdomain,
        "tld": tld,
        "path": path,
        "query": query,
        "fragment": fragment,
        "port": port
    }


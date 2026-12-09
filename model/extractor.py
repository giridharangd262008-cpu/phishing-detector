# model/extractor.py
import re
from urllib.parse import urlparse
import socket

# Common URL Shorteners
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "adf.ly",
    "ow.ly", "rebrand.ly", "bit.do", "lnkd.in", "db.tt", "qr.ae", "git.io"
}

# Suspicious TLDs
SUSPICIOUS_TLDS = {
    "xyz", "top", "fit", "gq", "tk", "ml", "ga", "cf", "buzz", "club",
    "work", "icu", "vip", "monster", "info", "cc", "ws", "asia", "click"
}

# Suspicious Keywords in URL (domain or path)
SUSPICIOUS_KEYWORDS = {
    "login", "signin", "secure", "verify", "account", "update", "banking",
    "paypal", "admin", "webscr", "ebayisapi", "wp-content", "wp-admin",
    "free", "gift", "bonus", "confirm", "support", "service", "billing"
}

# Known Target Brands and their official base hostnames
BRAND_OFFICIAL_DOMAINS = {
    "paypal": ["paypal.com", "paypal.co.uk", "paypal.net"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "sharepoint.com", "microsoftonline.com"],
    "netflix": ["netflix.com", "netflix.net"],
    "chase": ["chase.com", "chaseonline.chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com", "bofa.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "google.co.in", "google.co.uk"],
    "facebook": ["facebook.com", "fb.com", "messenger.com"],
    "instagram": ["instagram.com"],
    "binance": ["binance.com", "binance.us"],
    "metamask": ["metamask.io"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.co.jp", "amazon.de"],
    "ebay": ["ebay.com", "ebay.co.uk"],
    "apple": ["apple.com", "icloud.com", "itunes.com"],
    "dropbox": ["dropbox.com"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"]
}

# Common TLD substrings to check in subdomains
COMMON_TLD_SUBSTRINGS = [".com.", ".org.", ".net.", ".co.", ".info.", ".xyz.", ".top."]

def is_ip_address(hostname: str) -> int:
    """Check if the hostname is an IP address (v4 or v6)."""
    if not hostname:
        return 0
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
        return 1
    try:
        socket.inet_pton(socket.AF_INET6, hostname)
        return 1
    except (socket.error, NameError):
        return 0

def check_brand_typosquatting(hostname: str) -> int:
    """
    Checks if a hostname contains a major brand name but is not the official domain of that brand.
    e.g., 'secure-paypal-login.net' -> Contains brand 'paypal' but domain is not 'paypal.com' -> returns 1.
    """
    if not hostname:
        return 0
        
    hostname_lower = hostname.lower()
    
    for brand, official_hosts in BRAND_OFFICIAL_DOMAINS.items():
        if brand in hostname_lower:
            # Check if this hostname actually matches or ends with any of the official hosts
            is_official = False
            for official_host in official_hosts:
                # Host matches exactly or ends with .official_host (e.g. login.paypal.com)
                if hostname_lower == official_host or hostname_lower.endswith("." + official_host):
                    is_official = True
                    break
            if not is_official:
                return 1 # Typo/Spoof detected
                
    return 0

def check_tld_in_subdomain(hostname: str) -> int:
    """
    Checks if a TLD string appears in the subdomain portion of the hostname.
    e.g., 'paypal.com.verification.xyz' -> TLD '.com.' is in the subdomain -> returns 1.
    """
    if not hostname:
        return 0
        
    hostname_lower = hostname.lower()
    
    # We remove the final TLD from the hostname
    parts = hostname_lower.split(".")
    if len(parts) <= 2:
        return 0 # No subdomain possible
        
    subdomain_part = ".".join(parts[:-2]) + "." # e.g. 'paypal.com.verification' -> 'paypal.com.'
    
    for tld_pattern in COMMON_TLD_SUBSTRINGS:
        if tld_pattern in subdomain_part:
            return 1
            
    return 0

def extract_features(url: str) -> dict:
    """
    Extracts numerical features from a URL.
    Returns a dictionary of features.
    """
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        parsed_url = urlparse("http://" + url)
        has_http = 1
    else:
        parsed_url = urlparse(url)
        has_http = 1 if parsed_url.scheme.lower() == "http" else 0

    hostname = parsed_url.hostname or ""
    path = parsed_url.path or ""
    query = parsed_url.query or ""
    
    # Existing Features
    url_length = len(url)
    domain_length = len(hostname)
    path_length = len(path)
    qty_dots = hostname.count(".")
    qty_hyphens = hostname.count("-")
    qty_slash = url.count("/")
    qty_questionmark = url.count("?")
    qty_equal = url.count("=")
    qty_at = url.count("@")
    
    # Subdomain calculation
    clean_host = hostname.lower()
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]
    parts = clean_host.split(".")
    qty_subdomains = max(0, len(parts) - 2) if len(parts) > 1 else 0
    
    has_ip = is_ip_address(hostname)
    has_shortener = 1 if hostname.lower() in SHORTENERS else 0
    tld = hostname.split(".")[-1].lower() if "." in hostname else ""
    has_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    
    has_suspicious_keyword = 0
    combined_url = (hostname + path + query).lower()
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in combined_url:
            has_suspicious_keyword = 1
            break

    # NEW ADVANCED FEATURES
    # 1. Digit counts in domain
    qty_digits_domain = sum(c.isdigit() for c in hostname)
    
    # 2. Digit counts in full URL
    qty_digits_url = sum(c.isdigit() for c in url)
    
    # 3. Directory depth (subdirectories count)
    qty_subdirectories = path.count("/")
    
    # 4. Double slash in path/query
    has_double_slash = 1 if "//" in (path + query) else 0
    
    # 5. TLD spoofing in subdomain
    tld_in_subdomain = check_tld_in_subdomain(hostname)
    
    # 6. Brand typosquatting
    domain_contains_brand_typo = check_brand_typosquatting(hostname)
            
    return {
        # Original features
        "url_length": url_length,
        "domain_length": domain_length,
        "path_length": path_length,
        "qty_dots": qty_dots,
        "qty_hyphens": qty_hyphens,
        "qty_slash": qty_slash,
        "qty_questionmark": qty_questionmark,
        "qty_equal": qty_equal,
        "qty_at": qty_at,
        "qty_subdomains": qty_subdomains,
        "has_ip": has_ip,
        "has_http": has_http,
        "has_shortener": has_shortener,
        "has_suspicious_tld": has_suspicious_tld,
        "has_suspicious_keyword": has_suspicious_keyword,
        
        # New advanced features
        "qty_digits_domain": qty_digits_domain,
        "qty_digits_url": qty_digits_url,
        "qty_subdirectories": qty_subdirectories,
        "has_double_slash": has_double_slash,
        "tld_in_subdomain": tld_in_subdomain,
        "domain_contains_brand_typo": domain_contains_brand_typo
    }

def get_feature_names() -> list:
    """Returns the exact ordered list of feature names used for model input."""
    return [
        "url_length",
        "domain_length",
        "path_length",
        "qty_dots",
        "qty_hyphens",
        "qty_slash",
        "qty_questionmark",
        "qty_equal",
        "qty_at",
        "qty_subdomains",
        "has_ip",
        "has_http",
        "has_shortener",
        "has_suspicious_tld",
        "has_suspicious_keyword",
        # New features
        "qty_digits_domain",
        "qty_digits_url",
        "qty_subdirectories",
        "has_double_slash",
        "tld_in_subdomain",
        "domain_contains_brand_typo"
    ]

def extract_features_vector(url: str) -> list:
    """Extracts features as a list of numerical values in order."""
    features_dict = extract_features(url)
    return [features_dict[name] for name in get_feature_names()]

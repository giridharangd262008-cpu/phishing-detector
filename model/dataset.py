# model/dataset.py
import os
import csv
import random
from extractor import extract_features, get_feature_names

# Base lists for generating benign (safe) URLs
BENIGN_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "wikipedia.org", "yahoo.com",
    "amazon.com", "twitter.com", "instagram.com", "linkedin.com", "reddit.com",
    "github.com", "microsoft.com", "netflix.com", "apple.com", "nytimes.com",
    "medium.com", "zoom.us", "slack.com", "spotify.com", "adobe.com",
    "dropbox.com", "quora.com", "pinterest.com", "tumblr.com", "wordpress.com",
    "blogger.com", "paypal.com", "ebay.com", "craigslist.org", "imdb.com",
    "stackoverflow.com", "imgur.com", "vimeo.com", "cnn.com", "bbc.co.uk",
    "huffpost.com", "wsj.com", "forbes.com", "reuters.com", "bloomberg.com",
    "usps.com", "fedex.com", "ups.com", "wellsfargo.com", "chase.com",
    "bankofamerica.com", "citibank.com", "target.com", "walmart.com", "ikea.com",
    "booking.com", "salesforce.com", "tripadvisor.com", "weather.com", "cnet.com",
    "espn.com", "gamepedia.com", "webmd.com", "nih.gov", "loc.gov", "nasa.gov",
    "ucla.edu", "harvard.edu", "mit.edu", "stanford.edu", "ox.ac.uk", "cam.ac.uk"
]

BENIGN_PATHS = [
    "", "/", "/wiki/Main_Page", "/search?q=machine+learning", "/about",
    "/contact-us", "/pricing", "/features", "/docs/api", "/blog/post/2026",
    "/settings/profile", "/watch?v=dQw4w9WgXcQ", "/download/installer.msi",
    "/register", "/legal/privacy-policy", "/support/home", "/categories/electronics",
    "/jobs/apply", "/products/item-482910", "/news/world-updates",
    "/explore/trending", "/feed", "/dashboard/analytics", "/u/username", "/c/channels"
]

# Phishing target brands
PHISHING_TARGET_BRANDS = [
    "paypal", "microsoft", "netflix", "chase", "wellsfargo", "bankofamerica",
    "steam", "google", "facebook", "instagram", "binance", "metamask",
    "amazon", "ebay", "apple", "dropbox", "dhl", "fedex"
]

PHISHING_KEYWORDS = [
    "login", "verify", "secure", "signin", "update", "account", "billing",
    "bonus", "free", "gift", "recover", "dispatched", "suspended", "banking",
    "support", "verification", "check", "client", "portal", "confirm"
]

TLDS = ["com", "net", "org", "co"]
SUSPICIOUS_TLDS_LIST = ["xyz", "top", "fit", "gq", "tk", "ml", "ga", "cf", "buzz", "club", "vip", "monster", "info"]
SHORTENER_DOMAINS = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "rebrand.ly"]

def generate_benign_urls(count):
    urls = []
    # Generate variations
    for _ in range(count):
        domain = random.choice(BENIGN_DOMAINS)
        
        # Decide path depth
        path_segs = [random.choice(BENIGN_PATHS).strip("/") for _ in range(random.randint(0, 2))]
        path = "/" + "/".join([s for s in path_segs if s]) if path_segs else ""
        if path == "/":
            path = ""
            
        # Decide scheme (HTTPS is much more common for benign)
        scheme = "https://" if random.random() < 0.96 else "http://"
        
        # Optionally add a www prefix
        sub = "www." if random.random() < 0.7 else ""
        
        # Optionally add clean numeric IDs (like date or article number) in path
        if path and random.random() < 0.2:
            path += f"/{random.randint(1000, 99999)}"
            
        urls.append(f"{scheme}{sub}{domain}{path}")
    return list(set(urls))

def generate_phishing_urls(count):
    urls = []
    for _ in range(count * 2): # generate surplus to guarantee unique size
        style = random.choice([
            "typosquatting", 
            "subdomain_spoofing", 
            "ip_address", 
            "shortener", 
            "complex_nested", 
            "tld_in_subdomain",
            "redirect_double_slash"
        ])
        
        # Inject digits into hostname
        digit_suffix = str(random.randint(0, 999)) if random.random() < 0.6 else ""
        
        if style == "typosquatting":
            # e.g., secure-paypal-login203.xyz/login.php
            brand = random.choice(PHISHING_TARGET_BRANDS)
            keyword = random.choice(PHISHING_KEYWORDS)
            tld = random.choice(SUSPICIOUS_TLDS_LIST) if random.random() < 0.8 else random.choice(TLDS)
            scheme = "http://" if random.random() < 0.75 else "https://"
            urls.append(f"{scheme}{keyword}-{brand}{digit_suffix}.{tld}/login.php")
            
        elif style == "subdomain_spoofing":
            # e.g., paypal.com.login-verify.top/secure/index.php
            brand = random.choice(PHISHING_TARGET_BRANDS)
            keyword = random.choice(PHISHING_KEYWORDS)
            tld = random.choice(SUSPICIOUS_TLDS_LIST)
            scheme = "http://" if random.random() < 0.7 else "https://"
            urls.append(f"{scheme}{brand}.com.{keyword}{digit_suffix}.{tld}/index.html")
            
        elif style == "tld_in_subdomain":
            # e.g. login.microsoft.com.account-update.tk
            brand = random.choice(PHISHING_TARGET_BRANDS)
            tld = random.choice(SUSPICIOUS_TLDS_LIST)
            scheme = "http://" if random.random() < 0.8 else "https://"
            urls.append(f"{scheme}{brand}.com.verify-login{digit_suffix}.{tld}/index.php")
            
        elif style == "ip_address":
            # e.g., http://192.168.4.120/verification/index.html
            ip = f"{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
            kw = random.choice(PHISHING_KEYWORDS)
            urls.append(f"http://{ip}/{kw}/index.html")
            
        elif style == "shortener":
            # e.g., http://bit.ly/4x9Ghz8
            shortener = random.choice(SHORTENER_DOMAINS)
            code = "".join(random.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=8))
            scheme = "http://" if random.random() < 0.6 else "https://"
            urls.append(f"{scheme}{shortener}/{code}")
            
        elif style == "complex_nested":
            # Deep subdirectories: e.g. http://secure-brand.net/update/security/login/auth/submit.php
            brand = random.choice(PHISHING_TARGET_BRANDS)
            tld = random.choice(TLDS)
            scheme = "http://" if random.random() < 0.75 else "https://"
            dirs = "/".join([random.choice(PHISHING_KEYWORDS) for _ in range(random.randint(3, 5))])
            urls.append(f"{scheme}secure-{brand}{digit_suffix}.{tld}/{dirs}/submit.php?id={random.randint(100000, 999999)}")
            
        elif style == "redirect_double_slash":
            # Double slash obfuscation: e.g., http://chase-login.net//www.chase.com
            brand = random.choice(PHISHING_TARGET_BRANDS)
            tld = random.choice(SUSPICIOUS_TLDS_LIST) if random.random() < 0.7 else random.choice(TLDS)
            scheme = "http://"
            target_official = f"www.{brand}.com"
            urls.append(f"{scheme}{brand}-portal{digit_suffix}.{tld}//{target_official}")
            
    # Shuffle and trim to target size
    shuffled = list(set(urls))
    random.shuffle(shuffled)
    return shuffled[:count]

def build_dataset(filename="phishing_dataset.csv", target_size=10000):
    half_size = target_size // 2
    
    print("Generating benign URLs...")
    benign_list = generate_benign_urls(half_size * 2)
    random.shuffle(benign_list)
    benign_list = benign_list[:half_size]
    
    print("Generating phishing URLs...")
    phishing_list = generate_phishing_urls(half_size * 2)
    random.shuffle(phishing_list)
    phishing_list = phishing_list[:half_size]
    
    print(f"Total Unique Benign: {len(benign_list)}")
    print(f"Total Unique Phishing: {len(phishing_list)}")
    
    dataset = []
    
    # Process benign
    for url in benign_list:
        features = extract_features(url)
        features["url"] = url
        features["label"] = 0
        dataset.append(features)
        
    # Process phishing
    for url in phishing_list:
        features = extract_features(url)
        features["url"] = url
        features["label"] = 1
        dataset.append(features)
        
    random.shuffle(dataset)
    
    # Save to CSV
    headers = ["url"] + get_feature_names() + ["label"]
    
    os.makedirs(os.path.dirname(os.path.abspath(filename)), exist_ok=True)
    
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(dataset)
        
    print(f"Dataset generated successfully at: {os.path.abspath(filename)}")

if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_path = os.path.join(script_dir, "phishing_dataset.csv")
    build_dataset(output_path, target_size=11000)

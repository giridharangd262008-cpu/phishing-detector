# backend/main.py
import sys
import os
import uvicorn
import shutil
from fastapi import FastAPI, HTTPException, Request, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel
import joblib

# Add project root, model, and backend dirs to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(PROJECT_ROOT)
sys.path.append(os.path.join(PROJECT_ROOT, "model"))
sys.path.append(os.path.join(PROJECT_ROOT, "backend"))

import config
from model.extractor import extract_features, extract_features_vector, get_feature_names
import database as db
import network_scanner

# Initialize FastAPI app
app = FastAPI(
    title="AegisShield Phishing Detector API",
    description="API for analyzing URLs and managing URL blacklist.",
    version="1.2.0"
)

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load the Machine Learning model
MODEL_LOADED = False
model = None

def load_ml_model():
    """Attempts to load or reload the machine learning model from disk."""
    global model, MODEL_LOADED
    try:
        if os.path.exists(config.MODEL_PATH):
            model = joblib.load(config.MODEL_PATH)
            MODEL_LOADED = True
            print(f"[MODEL LOADED] Successfully loaded model from {config.MODEL_PATH}")
            return True
        else:
            MODEL_LOADED = False
            model = None
            print(f"[MODEL WARNING] Model file NOT found at {config.MODEL_PATH}. Running in HEURISTIC fallback.")
            return False
    except Exception as e:
        MODEL_LOADED = False
        model = None
        print(f"[MODEL ERROR] Error loading model: {e}. Falling back to heuristics.")
        return False

# Initial Load
load_ml_model()

# Pydantic models for API validation
class URLAnalysisRequest(BaseModel):
    url: str

class BlacklistRequest(BaseModel):
    url_pattern: str
    reason: str

# Database auto-init on startup
@app.on_event("startup")
def startup_db_init():
    db.init_db()

def calculate_heuristic_score(features: dict, network: dict) -> float:
    """
    Fallback risk score calculator based on heuristics (updated with network features).
    Returns a score between 0 and 100.
    """
    # If DNS fails to resolve, this is extremely suspicious
    if not network["dns_resolved"]:
        return 99.0
        
    score = 0
    
    # 1. Active network factors
    if not network["ssl_active"]:
        score += 20  # Lacks valid SSL certificate
        
    # 2. Critical static flags (High Weights)
    if features["domain_contains_brand_typo"] == 1:
        score += 35  # Typosquatting
    if features["tld_in_subdomain"] == 1:
        score += 30  # Subdomain spoofing
    if features["has_ip"] == 1:
        score += 35  # Raw IP address hostname
    if features["qty_at"] > 0:
        score += 30  # Obfuscating user info in URL
    if features["has_double_slash"] == 1:
        score += 25  # Redirection tricks
    if features["has_shortener"] == 1:
        score += 20  # Obfuscated shortener domain
    if features["has_suspicious_tld"] == 1:
        score += 25  # Phishing TLD
    if features["has_suspicious_keyword"] == 1:
        score += 25  # Contains e.g. login/secure
    if features["has_http"] == 1:
        score += 15  # Lacks TLS/SSL
        
    # 3. Structural anomalies (Medium/Low Weights)
    if features["qty_dots"] > 3:
        score += 15
    elif features["qty_dots"] > 2:
        score += 5
        
    if features["qty_subdomains"] > 2:
        score += 20
    elif features["qty_subdomains"] > 1:
        score += 10
        
    if features["qty_hyphens"] > 2:
        score += 15
    elif features["qty_hyphens"] > 0:
        score += 5
        
    if features["qty_slash"] > 4:
        score += 10
        
    if features["qty_subdirectories"] > 3:
        score += 15
        
    if features["qty_digits_domain"] > 4:
        score += 15
        
    final_score = min(98.0, max(1.0, float(score)))
    return final_score

# API Routes

@app.post("/api/analyze")
async def analyze_url(req: URLAnalysisRequest):
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
        
    # 1. Extract Features
    try:
        features = extract_features(url)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse URL: {str(e)}")
        
    # 2. Perform Active Network Scan (DNS / SSL Certificate verification)
    try:
        network_diagnostics = network_scanner.scan_domain(url)
    except Exception as e:
        print(f"[SCANNER ERROR] Active scan failed: {e}", file=sys.stderr)
        network_diagnostics = {
            "domain": "",
            "dns_resolved": False,
            "ip_address": "Scan Error",
            "ssl_active": False,
            "ssl_issuer": "Scan Error",
            "ssl_expiry": "N/A",
            "ssl_days_remaining": -1,
            "active_scan_completed": False
        }
        
    # 3. Check Blacklist
    blacklist_match = db.check_blacklist_match(url)
    
    if blacklist_match:
        risk_score = 100
        risk_level = "BLACKLISTED"
        is_phishing = True
        method = "Blacklist Database Match"
        reason = blacklist_match["reason"]
        blacklist_id = blacklist_match["id"]
    else:
        reason = None
        blacklist_id = None
        # 4. Calculate Risk Score
        if MODEL_LOADED:
            try:
                vector = extract_features_vector(url)
                # Predict probability
                prob = model.predict_proba([vector])[0][1]
                risk_score = int(prob * 100)
                method = "Machine Learning Classifier"
                
                # Dynamic override: If DNS doesn't resolve or typosquatting is verified,
                # we adjust ML results to prevent false negatives
                if not network_diagnostics["dns_resolved"]:
                    risk_score = 99
                    method = "ML + DNS Verification Check"
                elif features["domain_contains_brand_typo"] == 1 and risk_score < 50:
                    risk_score = max(risk_score, 75)
                    method = "ML + Typo Verification Check"
            except Exception as e:
                print(f"[PREDICTION ERROR] ML prediction failed: {e}. Using heuristic.", file=sys.stderr)
                risk_score = int(calculate_heuristic_score(features, network_diagnostics))
                method = "Heuristic Analyzer (Fallback)"
        else:
            risk_score = int(calculate_heuristic_score(features, network_diagnostics))
            method = "Heuristic Analyzer (No Trained Model)"
            
        # Determine risk level name
        if risk_score < 20:
            risk_level = "SAFE"
            is_phishing = False
        elif risk_score < 50:
            risk_level = "LOW RISK"
            is_phishing = False
        elif risk_score < 75:
            risk_level = "MODERATE RISK"
            is_phishing = True
        else:
            risk_level = "HIGH RISK"
            is_phishing = True

    # 5. Log in scan history
    db.add_scan_record(url, risk_score, risk_level, is_phishing)
    
    # 6. Build response details
    feature_breakdown = []
    
    # Map all 21 features
    feature_meanings = {
        "url_length": ("URL Length", f"{features['url_length']} chars"),
        "domain_length": ("Domain Length", f"{features['domain_length']} chars"),
        "path_length": ("Path Length", f"{features['path_length']} chars"),
        "qty_dots": ("Dots in Domain", f"{features['qty_dots']} dots"),
        "qty_hyphens": ("Hyphens in Domain", f"{features['qty_hyphens']} hyphens"),
        "qty_slash": ("Slashes in URL", f"{features['qty_slash']} slashes"),
        "qty_questionmark": ("Question Marks in URL", f"{features['qty_questionmark']}"),
        "qty_equal": ("Equals Signs in URL", f"{features['qty_equal']}"),
        "qty_at": ("'@' Symbol in URL", "Present" if features["qty_at"] > 0 else "Absent"),
        "qty_subdomains": ("Subdomains Count", f"{features['qty_subdomains']} subdomains"),
        "has_ip": ("Uses IP Address", "Yes" if features["has_ip"] == 1 else "No"),
        "has_http": ("Connection Security", "Insecure (HTTP)" if features["has_http"] == 1 else "Secure (HTTPS)"),
        "has_shortener": ("Uses URL Shortener", "Yes" if features["has_shortener"] == 1 else "No"),
        "has_suspicious_tld": ("Suspicious TLD", "Yes" if features["has_suspicious_tld"] == 1 else "No"),
        "has_suspicious_keyword": ("Suspicious Keywords", "Yes" if features["has_suspicious_keyword"] == 1 else "No"),
        "qty_digits_domain": ("Digits in Domain Name", f"{features['qty_digits_domain']} digits"),
        "qty_digits_url": ("Digits in entire URL", f"{features['qty_digits_url']} digits"),
        "qty_subdirectories": ("Directory Nesting Depth", f"{features['qty_subdirectories']} folders"),
        "has_double_slash": ("Obfuscation Redirect (//)", "Yes" if features["has_double_slash"] == 1 else "No"),
        "tld_in_subdomain": ("Subdomain TLD Spoofing", "Yes" if features["tld_in_subdomain"] == 1 else "No"),
        "domain_contains_brand_typo": ("Brand Typosquatting", "Yes" if features["domain_contains_brand_typo"] == 1 else "No"),
    }
    
    for key, (label, val) in feature_meanings.items():
        is_suspicious = False
        impact = "Neutral"
        
        # Determine suspicious triggers and display weights
        if key == "domain_contains_brand_typo" and features[key] == 1:
            is_suspicious, impact = True, "High Risk (+35%)"
        elif key == "tld_in_subdomain" and features[key] == 1:
            is_suspicious, impact = True, "High Risk (+30%)"
        elif key == "has_ip" and features[key] == 1:
            is_suspicious, impact = True, "High Risk (+35%)"
        elif key == "qty_at" and features[key] > 0:
            is_suspicious, impact = True, "High Risk (+30%)"
        elif key == "has_double_slash" and features[key] == 1:
            is_suspicious, impact = True, "Medium Risk (+25%)"
        elif key == "has_shortener" and features[key] == 1:
            is_suspicious, impact = True, "Medium Risk (+20%)"
        elif key == "has_suspicious_tld" and features[key] == 1:
            is_suspicious, impact = True, "Medium Risk (+25%)"
        elif key == "has_suspicious_keyword" and features[key] == 1:
            is_suspicious, impact = True, "Medium Risk (+25%)"
        elif key == "has_http" and features[key] == 1:
            is_suspicious, impact = True, "Low Risk (+15%)"
        elif key == "qty_dots" and features[key] > 3:
            is_suspicious, impact = True, "Medium Risk (+15%)"
        elif key == "qty_subdomains" and features[key] > 1:
            is_suspicious, impact = True, "Medium Risk (+15%)"
        elif key == "qty_subdirectories" and features[key] > 3:
            is_suspicious, impact = True, "Low Risk (+15%)"
        elif key == "qty_digits_domain" and features[key] > 4:
            is_suspicious, impact = True, "Low Risk (+15%)"
            
        feature_breakdown.append({
            "name": key,
            "label": label,
            "value": val,
            "is_suspicious": is_suspicious,
            "impact": impact
        })
        
    return {
        "url": url,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "is_phishing": is_phishing,
        "analysis_method": method,
        "is_blacklisted": blacklist_match is not None,
        "blacklist_reason": reason,
        "blacklist_id": blacklist_id,
        "features": feature_breakdown,
        "raw_features": features,
        "network_diagnostics": network_diagnostics
    }

@app.post("/api/upload-model")
async def upload_model(file: UploadFile = File(...)):
    """Receives and hot-reloads a joblib model file uploaded from the UI."""
    if not file.filename.endswith(".joblib"):
        raise HTTPException(status_code=400, detail="Only .joblib model files are accepted")
        
    try:
        # Save file to disk, overwriting existing
        with open(config.MODEL_PATH, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        # Try reloading the model in memory
        success = load_ml_model()
        
        if success:
            return {"message": "Model uploaded and hot-reloaded successfully!", "status": "ML_ACTIVE"}
        else:
            raise Exception("Model verification/unpickling failed.")
            
    except Exception as e:
        # If it failed to load, delete the corrupt file and fallback
        if os.path.exists(config.MODEL_PATH):
            os.remove(config.MODEL_PATH)
        load_ml_model()
        raise HTTPException(status_code=500, detail=f"Failed to load uploaded model: {str(e)}")

@app.get("/api/blacklist")
async def get_blacklist(search: str = None):
    return db.get_blacklist(search)

@app.post("/api/blacklist")
async def add_blacklist_entry(req: BlacklistRequest):
    url_pattern = req.url_pattern.strip()
    reason = req.reason.strip()
    
    if not url_pattern:
        raise HTTPException(status_code=400, detail="URL or Domain pattern cannot be empty")
    if not reason:
        raise HTTPException(status_code=400, detail="Reason cannot be empty")
        
    success = db.add_to_blacklist(url_pattern, reason)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to add entry to blacklist")
    return {"message": "Successfully blacklisted URL pattern", "url_pattern": url_pattern}

@app.delete("/api/blacklist/{entry_id}")
async def delete_blacklist_entry(entry_id: int):
    success = db.remove_from_blacklist(entry_id)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to delete entry from blacklist")
    return {"message": f"Successfully removed entry {entry_id} from blacklist"}

@app.get("/api/stats")
async def get_stats():
    stats = db.get_statistics()
    stats["engine_status"] = "Machine Learning Classifier" if MODEL_LOADED else "Heuristic Analyzer (Fallback)"
    stats["model_loaded"] = MODEL_LOADED
    return stats

@app.get("/api/history")
async def get_history(limit: int = 10):
    return db.get_scan_history(limit)

# Serves Frontend Single Page App
frontend_path = os.path.join(PROJECT_ROOT, "frontend")
if os.path.exists(frontend_path):
    app.mount("/css", StaticFiles(directory=os.path.join(frontend_path, "css")), name="css")
    app.mount("/js", StaticFiles(directory=os.path.join(frontend_path, "js")), name="js")
    
    @app.get("/")
    async def read_index():
        return FileResponse(os.path.join(frontend_path, "index.html"))
else:
    @app.get("/")
    async def root_fallback():
        return {
            "message": "FastAPI Phishing Detection Backend is running.",
            "frontend_status": "Not mounted (frontend directory missing)",
            "api_documentation": "/docs"
        }

if __name__ == "__main__":
    uvicorn.run("main:app", host=config.HOST, port=config.PORT, reload=True)

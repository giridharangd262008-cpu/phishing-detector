# AegisShield — Phishing URL Detector

A full-stack phishing URL detection application powered by a FastAPI backend, a trained scikit-learn classifier, active DNS/SSL network inspection, and a heuristic risk-scoring fallback.

## Features

- **ML-Based URL Classification:** Uses a trained scikit-learn pipeline (`phishing_model.joblib`) with lexical and structural URL feature extraction (`model/extractor.py`).
- **Heuristic Fallback Engine:** Automatically falls back to a weighted rule-based risk scorer if the model file is unavailable.
- **Active Network Inspection:** Checks DNS resolution and SSL/TLS certificate status (`backend/network_scanner.py`).
- **URL Blacklist Management:** Supports storing and managing flagged URL patterns and scan history in MySQL.
- **Interactive Web UI:** Clean frontend interface served alongside the FastAPI REST API.

## Tech Stack

- **Backend:** Python, FastAPI, Uvicorn, Pydantic
- **Machine Learning:** scikit-learn, joblib, pandas, numpy
- **Database:** MySQL (`mysql-connector-python`)
- **Frontend:** HTML, CSS, JavaScript (`frontend/`)

## Project Structure

```text
phishing-detector/
├── backend/
│   ├── main.py              # FastAPI app, ML/heuristic scoring & API routes
│   ├── database.py          # MySQL persistence & blacklist queries
│   └── network_scanner.py   # DNS & SSL inspection utilities
├── model/
│   ├── dataset.py           # Dataset utilities
│   ├── extractor.py         # URL feature extraction
│   └── train.py             # Model training script
├── frontend/
│   ├── index.html
│   ├── css/style.css
│   └── js/app.js
├── config.py                # Database & server configuration
├── phishing_model.joblib    # Pretrained ML model
├── requirements.txt
└── run.py                   # Automated venv setup & server launcher
```

## Getting Started

1. **Clone the repository**
   ```bash
   git clone https://github.com/giridharangd262008-cpu/phishing-detector.git
   cd phishing-detector
   ```

2. **Configure environment variables (optional, for MySQL)**
   Set `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, and `DB_NAME` as needed (see `config.py`).

3. **Run with the automated launcher**
   ```bash
   python run.py
   ```
   `run.py` automatically creates a `venv`, installs `requirements.txt`, verifies `phishing_model.joblib`, and starts Uvicorn at `http://127.0.0.1:8000`.

   Or run manually:
   ```bash
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
   ```

# run.py
import os
import sys
import subprocess
import platform

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))

def get_venv_binaries():
    """Gets the path to Python and Pip inside the virtual environment based on OS."""
    is_windows = platform.system().lower() == "windows"
    if is_windows:
        python_bin = os.path.join(PROJECT_ROOT, "venv", "Scripts", "python.exe")
        pip_bin = os.path.join(PROJECT_ROOT, "venv", "Scripts", "pip.exe")
    else:
        python_bin = os.path.join(PROJECT_ROOT, "venv", "bin", "python")
        pip_bin = os.path.join(PROJECT_ROOT, "venv", "bin", "pip")
    return python_bin, pip_bin

def setup_virtual_environment():
    """Creates the venv and installs requirements inside it."""
    python_bin, pip_bin = get_venv_binaries()
    
    # Check if virtual environment already exists
    if not os.path.exists(python_bin):
        print("Creating a new Python virtual environment in 'venv'...")
        try:
            subprocess.run([sys.executable, "-m", "venv", "venv"], check=True)
            print("Virtual environment created successfully.")
        except subprocess.CalledProcessError as e:
            print(f"Error creating virtual environment: {e}")
            sys.exit(1)
    else:
        print("Virtual environment already exists.")
        
    # Install/upgrade requirements
    requirements_file = os.path.join(PROJECT_ROOT, "requirements.txt")
    if os.path.exists(requirements_file):
        print("Installing required packages from requirements.txt inside venv...")
        try:
            # Use python -m pip to avoid Windows pip.exe lock/permission errors
            subprocess.run([python_bin, "-m", "pip", "install", "-r", requirements_file], check=True)
            print("Dependencies installed successfully.")
        except subprocess.CalledProcessError as e:
            print(f"Error installing dependencies: {e}")
            sys.exit(1)
    else:
        print("[WARNING] requirements.txt not found. Skipping dependency installation.")

def check_model_status():
    """Warns the user if the model joblib file is missing."""
    model_path = os.path.join(PROJECT_ROOT, "phishing_model.joblib")
    if not os.path.exists(model_path):
        print("\n" + "="*70)
        print("[NOTICE] 'phishing_model.joblib' is missing from the project root.")
        print("The backend will run using a rule-based Heuristics Scorer (fallback).")
        print("To enable machine learning predictions:")
        print("  1. Copy the training files in 'model/' folder to Google Colab.")
        print("  2. Train the model there and download 'phishing_model.joblib'.")
        print("  3. Place the downloaded joblib file in the root of this project.")
        print("="*70 + "\n")
    else:
        print("\n[INFO] 'phishing_model.joblib' found in project root. ML predictions active.\n")

def start_server():
    """Starts the FastAPI backend using the virtual environment's python."""
    python_bin, _ = get_venv_binaries()
    
    print("Starting AegisShield FastAPI Backend Server...")
    print("Open your browser and navigate to: http://127.0.0.1:8000\n")
    
    try:
        # We run uvicorn inside the backend directory as cwd, or run it pointing to backend.main:app
        # Running from project root, with backend.main:app
        subprocess.run([
            python_bin, 
            "-m", 
            "uvicorn", 
            "backend.main:app", 
            "--host", "127.0.0.1", 
            "--port", "8000", 
            "--reload"
        ], cwd=PROJECT_ROOT)
    except KeyboardInterrupt:
        print("\nStopping server...")

if __name__ == "__main__":
    setup_virtual_environment()
    check_model_status()
    start_server()

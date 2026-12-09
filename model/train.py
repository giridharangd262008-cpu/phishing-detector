# model/train.py
"""
Phishing Website Detector Model Training & Optimization Script
--------------------------------------------------------------
This script compiles a 10,000+ sample URL dataset, extracts 21 features,
and trains multiple classifiers (Random Forest and Gradient Boosting).
It performs cross-validation, evaluates performance, and saves the best model.

Instructions for Google Colab:
1. Upload this file ('train.py'), 'extractor.py', and 'dataset.py' to your Colab workspace.
2. In Colab, install required packages:
   !pip install scikit-learn pandas numpy joblib
3. Run this script in Colab:
   !python train.py
4. Download the generated 'phishing_model.joblib' and place it in your local project root.
"""

import os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, KFold, cross_val_score
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix, f1_score
import joblib

# Import features description from extractor
from extractor import get_feature_names

def train_and_optimize():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    dataset_path = os.path.join(script_dir, "phishing_dataset.csv")
    model_output_path = os.path.join(script_dir, "..", "phishing_model.joblib")
    
    # 1. Generate dataset if missing
    if not os.path.exists(dataset_path):
        print("Dataset CSV not found. Generating a new 10,000+ sample dataset first...")
        from dataset import build_dataset
        build_dataset(dataset_path, target_size=11000)
        
    print(f"\nLoading dataset from: {dataset_path}")
    df = pd.read_csv(dataset_path)
    
    # 2. Extract features and label
    feature_cols = get_feature_names()
    X = df[feature_cols]
    y = df["label"]
    
    print(f"Dataset Size: {df.shape[0]} samples (Balanced: {y.value_counts().to_dict()})")
    print(f"Total Features: {len(feature_cols)}")
    
    # 3. Train-test split (80% train, 20% test)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # K-Fold Cross-Validation setup
    kf = KFold(n_splits=5, shuffle=True, random_state=42)
    
    # Model 1: Random Forest
    print("\n--- Training Model 1: Random Forest ---")
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=18,
        min_samples_split=4,
        random_state=42,
        class_weight="balanced"
    )
    rf_cv_scores = cross_val_score(rf_model, X_train, y_train, cv=kf, scoring="f1")
    print(f"Random Forest 5-Fold CV F1-Scores: {rf_cv_scores}")
    print(f"Mean CV F1-Score: {rf_cv_scores.mean() * 100:.2f}%")
    
    rf_model.fit(X_train, y_train)
    rf_preds = rf_model.predict(X_test)
    rf_f1 = f1_score(y_test, rf_preds)
    rf_acc = accuracy_score(y_test, rf_preds)
    print(f"Test Accuracy: {rf_acc * 100:.2f}% | Test F1-Score: {rf_f1 * 100:.2f}%")
    
    # Model 2: Gradient Boosting
    print("\n--- Training Model 2: Gradient Boosting ---")
    gb_model = GradientBoostingClassifier(
        n_estimators=150,
        learning_rate=0.1,
        max_depth=6,
        subsample=0.8,
        random_state=42
    )
    gb_cv_scores = cross_val_score(gb_model, X_train, y_train, cv=kf, scoring="f1")
    print(f"Gradient Boosting 5-Fold CV F1-Scores: {gb_cv_scores}")
    print(f"Mean CV F1-Score: {gb_cv_scores.mean() * 100:.2f}%")
    
    gb_model.fit(X_train, y_train)
    gb_preds = gb_model.predict(X_test)
    gb_f1 = f1_score(y_test, gb_preds)
    gb_acc = accuracy_score(y_test, gb_preds)
    print(f"Test Accuracy: {gb_acc * 100:.2f}% | Test F1-Score: {gb_f1 * 100:.2f}%")
    
    # 4. Compare and select the best model
    best_model_name = ""
    best_model = None
    best_preds = None
    
    if gb_f1 > rf_f1:
        best_model_name = "Gradient Boosting"
        best_model = gb_model
        best_preds = gb_preds
        best_f1 = gb_f1
    else:
        best_model_name = "Random Forest"
        best_model = rf_model
        best_preds = rf_preds
        best_f1 = rf_f1
        
    print("\n" + "="*50)
    print(f"WINNING MODEL SELECTED: {best_model_name}")
    print("="*50)
    
    # Print Confusion Matrix & Report for best model
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, best_preds))
    print("\nClassification Report:")
    print(classification_report(y_test, best_preds, target_names=["Safe URL", "Phishing URL"]))
    
    # 5. Extract Feature Importances
    print("\nFeature Importances (Top Predictive Features):")
    importances = best_model.feature_importances_
    indices = np.argsort(importances)[::-1]
    
    for i, idx in enumerate(indices[:10]):
        print(f"{i+1}. {feature_cols[idx]:<30} : {importances[idx] * 100:.2f}%")
        
    # 6. Save Winning Model
    os.makedirs(os.path.dirname(os.path.abspath(model_output_path)), exist_ok=True)
    joblib.dump(best_model, model_output_path)
    print(f"\nSaved best model '{best_model_name}' to: {os.path.abspath(model_output_path)}")
    print("Ensure this file is placed in your local project root directory.")

if __name__ == "__main__":
    train_and_optimize()

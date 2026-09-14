"""
DNS Security Gateway
DGA Machine Learning Training

Trains an XGBoost model to classify domains as:
    0 = LEGITIMATE
    1 = DGA

Uses the 22-feature DomainFeatureExtractor.
"""

import csv
import json
from pathlib import Path

import numpy as np
import xgboost as xgb

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from features import DomainFeatureExtractor


# =========================================================
# PROJECT PATHS
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DGA_DATASET = (
    PROJECT_ROOT
    / "ml"
    / "datasets"
    / "dga"
    / "dga1"
    / "DGA_domains_dataset-master"
    / "dga_domains_full.csv"
)

MODEL_DIRECTORY = (
    PROJECT_ROOT
    / "ml"
    / "models"
)

MODEL_FILE = (
    MODEL_DIRECTORY
    / "dga_xgboost.json"
)

FEATURE_FILE = (
    MODEL_DIRECTORY
    / "feature_names.json"
)


# =========================================================
# CONFIGURATION
# =========================================================

TEST_SIZE = 0.20
RANDOM_STATE = 42


FEATURE_NAMES = [
    "length",
    "digit_count",
    "letter_count",
    "hyphen_count",
    "dot_count",
    "vowel_count",
    "consonant_count",
    "digit_ratio",
    "vowel_ratio",
    "unique_characters",
    "entropy",
    "longest_label",
    "unique_ratio",
    "average_label_length",
    "subdomain_count",
    "consecutive_consonants",
    "consecutive_digits",
    "repeated_characters",
    "letter_ratio",
    "hyphen_ratio",
    "alphanumeric_ratio",
    "suspicious_pattern",
]


# =========================================================
# LOAD DATASET
# =========================================================

def load_dataset():
    """Load DGA and legitimate domains."""

    print("[DATA] Loading dataset...")
    print(f"[DATA] File: {DGA_DATASET}")

    domains = []
    labels = []

    dga_count = 0
    legit_count = 0

    with open(
        DGA_DATASET,
        "r",
        encoding="utf-8",
        errors="ignore",
    ) as file:

        reader = csv.reader(file)

        for row in reader:

            if len(row) < 3:
                continue

            label = row[0].strip().lower()
            domain = row[2].strip().lower()

            if not domain:
                continue

            if label == "dga":

                domains.append(domain)
                labels.append(1)
                dga_count += 1

            elif label == "legit":

                domains.append(domain)
                labels.append(0)
                legit_count += 1

    print()
    print(f"[DATA] Total domains     : {len(domains)}")
    print(f"[DATA] DGA domains       : {dga_count}")
    print(f"[DATA] Legitimate domains: {legit_count}")

    return domains, labels


# =========================================================
# FEATURE EXTRACTION
# =========================================================

def extract_dataset_features(domains):
    """Convert domains into ML feature vectors."""

    print()
    print("[FEATURES] Extracting features...")

    extractor = DomainFeatureExtractor()

    features = []

    total = len(domains)

    progress_step = 100000

    for index, domain in enumerate(domains, start=1):

        vector = extractor.extract(domain)

        features.append(vector)

        if index % progress_step == 0:
            print(
                f"[FEATURES] Processed "
                f"{index}/{total}"
            )

    print(
        f"[FEATURES] Completed: {total}"
    )

    return np.asarray(
        features,
        dtype=np.float32,
    )


# =========================================================
# TRAIN MODEL
# =========================================================

def train_model(X_train, y_train):
    """Train XGBoost classifier."""

    print()
    print("[MODEL] Training XGBoost...")
    print("[MODEL] Please wait...")

    model = xgb.XGBClassifier(
        n_estimators=500,
        max_depth=8,
        learning_rate=0.05,
        subsample=0.85,
        colsample_bytree=0.85,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    model.fit(
        X_train,
        y_train,
    )

    print("[MODEL] Training complete.")

    return model


# =========================================================
# EVALUATION
# =========================================================

def evaluate_model(model, X_test, y_test):
    """Evaluate the trained model."""

    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions,
    )

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0,
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0,
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0,
    )

    matrix = confusion_matrix(
        y_test,
        predictions,
    )

    print()
    print("=" * 60)
    print("MODEL EVALUATION")
    print("=" * 60)

    print()
    print(
        f"Accuracy  : {accuracy * 100:.2f}%"
    )

    print(
        f"Precision : {precision * 100:.2f}%"
    )

    print(
        f"Recall    : {recall * 100:.2f}%"
    )

    print(
        f"F1 Score  : {f1 * 100:.2f}%"
    )

    print()
    print("Classification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "LEGIT",
                "DGA",
            ],
            zero_division=0,
        )
    )

    print("Confusion Matrix:")

    print(matrix)

    return {
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
    }


# =========================================================
# SAVE MODEL
# =========================================================

def save_model(model, metrics):
    """Save model and feature information."""

    MODEL_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    model.save_model(
        MODEL_FILE
    )

    with open(
        FEATURE_FILE,
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            {
                "feature_count": len(
                    FEATURE_NAMES
                ),
                "features": FEATURE_NAMES,
                "metrics": metrics,
            },
            file,
            indent=4,
        )

    print()
    print(
        f"[MODEL] Saved to: {MODEL_FILE}"
    )

    print(
        f"[MODEL] Feature info saved to: "
        f"{FEATURE_FILE}"
    )


# =========================================================
# MAIN
# =========================================================

def main():
    """Run the complete ML training pipeline."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - DGA ML TRAINING")
    print("=" * 60)

    # -----------------------------------------------------
    # LOAD
    # -----------------------------------------------------

    domains, labels = load_dataset()

    if not domains:
        raise RuntimeError(
            "No domains were loaded from the dataset."
        )

    # -----------------------------------------------------
    # FEATURES
    # -----------------------------------------------------

    X = extract_dataset_features(
        domains
    )

    y = np.asarray(
        labels,
        dtype=np.int32,
    )

    print()
    print(
        f"[FEATURES] Feature count: "
        f"{X.shape[1]}"
    )

    if X.shape[1] != len(FEATURE_NAMES):

        raise RuntimeError(
            "Feature count does not match "
            "FEATURE_NAMES."
        )

    # -----------------------------------------------------
    # SPLIT
    # -----------------------------------------------------

    print()
    print("[DATA] Splitting dataset...")

    X_train, X_test, y_train, y_test = (
        train_test_split(
            X,
            y,
            test_size=TEST_SIZE,
            random_state=RANDOM_STATE,
            stratify=y,
        )
    )

    print(
        f"[DATA] Training samples: "
        f"{len(X_train)}"
    )

    print(
        f"[DATA] Testing samples : "
        f"{len(X_test)}"
    )

    # -----------------------------------------------------
    # TRAIN
    # -----------------------------------------------------

    model = train_model(
        X_train,
        y_train,
    )

    # -----------------------------------------------------
    # EVALUATE
    # -----------------------------------------------------

    metrics = evaluate_model(
        model,
        X_test,
        y_test,
    )

    # -----------------------------------------------------
    # SAVE
    # -----------------------------------------------------

    save_model(
        model,
        metrics,
    )

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("DGA ML TRAINING COMPLETE")
    print("=" * 60)

    print(
        f"Final Accuracy: "
        f"{metrics['accuracy'] * 100:.2f}%"
    )


if __name__ == "__main__":
    main()
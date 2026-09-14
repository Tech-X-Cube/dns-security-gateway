"""
DNS Security Gateway
DGA Machine Learning Training

Trains an XGBoost model to distinguish
DGA domains from legitimate domains.
"""

import csv
import sys
from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)

from xgboost import XGBClassifier


# =========================================================
# PROJECT PATH
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATASET_FILE = (
    PROJECT_ROOT
    / "ml"
    / "datasets"
    / "dga"
    / "dga1"
    / "DGA_domains_dataset-master"
    / "dga_domains_full.csv"
)


# =========================================================
# FEATURE EXTRACTOR
# =========================================================

ML_DIRECTORY = PROJECT_ROOT / "ml"

if str(ML_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(ML_DIRECTORY))

from features import DomainFeatureExtractor


# =========================================================
# LOAD DATASET
# =========================================================

def load_dataset():
    """Load DGA and legitimate domains."""

    domains = []
    labels = []

    print("[DATA] Loading dataset...")
    print(f"[DATA] File: {DATASET_FILE}")

    if not DATASET_FILE.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_FILE}"
        )

    with open(
        DATASET_FILE,
        "r",
        encoding="utf-8",
        errors="ignore",
        newline=""
    ) as file:

        reader = csv.reader(file)

        for row in reader:

            if len(row) < 3:
                continue

            label = row[0].strip().lower()
            domain = row[2].strip()

            if label not in ("dga", "legit"):
                continue

            if not domain:
                continue

            domains.append(domain)

            if label == "dga":
                labels.append(1)
            else:
                labels.append(0)

    print(f"[DATA] Total domains     : {len(domains)}")
    print(f"[DATA] DGA domains       : {sum(labels)}")
    print(
        f"[DATA] Legitimate domains: "
        f"{len(labels) - sum(labels)}"
    )

    return domains, labels


# =========================================================
# FEATURE EXTRACTION
# =========================================================

def build_features(domains):
    """Convert domains into numerical features."""

    print()
    print("[FEATURES] Extracting features...")

    extractor = DomainFeatureExtractor()

    features = []

    total = len(domains)

    for index, domain in enumerate(domains, start=1):

        features.append(
            extractor.extract(domain)
        )

        if index % 100000 == 0:
            print(
                f"[FEATURES] Processed "
                f"{index}/{total}"
            )

    print(
        f"[FEATURES] Completed: {len(features)}"
    )

    return features


# =========================================================
# TRAIN XGBOOST
# =========================================================

def train_model(X_train, y_train):
    """Train the XGBoost classifier."""

    print()
    print("[MODEL] Training XGBoost...")
    print("[MODEL] Please wait...")

    model = XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )

    model.fit(
        X_train,
        y_train
    )

    print("[MODEL] Training complete.")

    return model


# =========================================================
# EVALUATE
# =========================================================

def evaluate_model(model, X_test, y_test):
    """Evaluate model performance."""

    print()
    print("=" * 60)
    print("MODEL EVALUATION")
    print("=" * 60)

    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0
    )

    print()
    print(f"Accuracy  : {accuracy * 100:.2f}%")
    print(f"Precision : {precision * 100:.2f}%")
    print(f"Recall    : {recall * 100:.2f}%")
    print(f"F1 Score  : {f1 * 100:.2f}%")

    print()
    print("Classification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "LEGIT",
                "DGA"
            ],
            zero_division=0
        )
    )

    print("Confusion Matrix:")
    print(
        confusion_matrix(
            y_test,
            predictions
        )
    )

    return accuracy


# =========================================================
# SAVE MODEL
# =========================================================

def save_model(model):
    """Save trained XGBoost model."""

    model_directory = (
        PROJECT_ROOT
        / "ml"
        / "models"
    )

    model_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    model_file = (
        model_directory
        / "dga_xgboost.json"
    )

    model.save_model(
        str(model_file)
    )

    print()
    print(
        f"[MODEL] Saved to: {model_file}"
    )


# =========================================================
# MAIN
# =========================================================

def main():

    print("=" * 60)
    print("DNS SECURITY GATEWAY - DGA ML TRAINING")
    print("=" * 60)

    # -----------------------------------------------------
    # LOAD DATA
    # -----------------------------------------------------

    domains, labels = load_dataset()

    if len(domains) < 100:
        raise RuntimeError(
            "Dataset contains too few valid domains."
        )

    # -----------------------------------------------------
    # EXTRACT FEATURES
    # -----------------------------------------------------

    features = build_features(
        domains
    )

    # -----------------------------------------------------
    # SPLIT DATA
    # -----------------------------------------------------

    print()
    print("[DATA] Splitting dataset...")

    X_train, X_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=0.20,
        random_state=42,
        stratify=labels,
    )

    print(
        f"[DATA] Training samples: {len(X_train)}"
    )

    print(
        f"[DATA] Testing samples : {len(X_test)}"
    )

    # -----------------------------------------------------
    # TRAIN
    # -----------------------------------------------------

    model = train_model(
        X_train,
        y_train
    )

    # -----------------------------------------------------
    # EVALUATE
    # -----------------------------------------------------

    accuracy = evaluate_model(
        model,
        X_test,
        y_test
    )

    # -----------------------------------------------------
    # SAVE
    # -----------------------------------------------------

    save_model(
        model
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
        f"{accuracy * 100:.2f}%"
    )


# =========================================================
# PROGRAM ENTRY POINT
# =========================================================

if __name__ == "__main__":
    main()
"""
DNS Security Gateway
XGBoost Machine Learning Detector

This module loads a trained XGBoost model and predicts
whether a DNS domain has malicious/DGA-like characteristics.
"""

from pathlib import Path

import numpy as np
from xgboost import XGBClassifier


class XGBoostDomainDetector:
    """
    XGBoost-based DNS domain classifier.

    Prediction:
        0 = BENIGN
        1 = SUSPICIOUS / MALICIOUS
    """

    FEATURE_NAMES = [
        "length",
        "digit_count",
        "letter_count",
        "hyphen_count",
        "digit_ratio",
        "entropy",
        "vowel_count",
        "consonant_count",
        "vowel_ratio",
        "consonant_ratio",
        "longest_consonant_run",
        "character_diversity",
    ]

    def __init__(self, model_path=None):

        project_root = (
            Path(__file__).resolve().parents[2]
        )

        if model_path is None:
            model_path = (
                project_root
                / "models"
                / "xgboost_domain_model.json"
            )

        self.model_path = Path(model_path)

        self.model = None

        print("[ML] XGBoost Domain Detector initialized.")

        self.load_model()

    # =====================================================
    # LOAD MODEL
    # =====================================================

    def load_model(self):
        """Load the trained XGBoost model."""

        if not self.model_path.exists():

            print(
                "[ML] WARNING: XGBoost model not found."
            )

            print(
                f"[ML] Expected model: {self.model_path}"
            )

            print(
                "[ML] Run train_model.py before using ML detection."
            )

            return False

        try:

            self.model = XGBClassifier()

            self.model.load_model(
                str(self.model_path)
            )

            print(
                "[ML] XGBoost model loaded successfully."
            )

            return True

        except Exception as error:

            print(
                f"[ML] ERROR loading model: {error}"
            )

            self.model = None

            return False

    # =====================================================
    # FEATURE VECTOR
    # =====================================================

    def _create_feature_vector(self, features):
        """
        Convert DGA feature dictionary into the vector
        expected by XGBoost.
        """

        values = []

        for name in self.FEATURE_NAMES:

            value = features.get(
                name,
                0
            )

            values.append(
                float(value)
            )

        return np.array(
            [values],
            dtype=np.float32
        )

    # =====================================================
    # PREDICT
    # =====================================================

    def predict(self, features):
        """
        Predict domain security status.

        Returns:
            dict containing:
                prediction
                probability
                risk
                model_status
        """

        if self.model is None:

            return {
                "prediction": 0,
                "probability": 0.0,
                "risk": "UNKNOWN",
                "model_status": "NOT_LOADED",
            }

        try:

            vector = self._create_feature_vector(
                features
            )

            prediction = int(
                self.model.predict(vector)[0]
            )

            probabilities = (
                self.model.predict_proba(vector)[0]
            )

            malicious_probability = float(
                probabilities[1]
            )

            probability_percent = round(
                malicious_probability * 100,
                2
            )

            if prediction == 1:

                risk = "HIGH"

            elif malicious_probability >= 0.35:

                risk = "MEDIUM"

            else:

                risk = "LOW"

            result = {
                "prediction": prediction,
                "probability": probability_percent,
                "risk": risk,
                "model_status": "ACTIVE",
            }

            return result

        except Exception as error:

            print(
                f"[ML] Prediction error: {error}"
            )

            return {
                "prediction": 0,
                "probability": 0.0,
                "risk": "UNKNOWN",
                "model_status": "ERROR",
            }
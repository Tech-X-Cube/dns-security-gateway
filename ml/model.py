"""
DNS Security Gateway
DGA Machine Learning Model

Loads the trained XGBoost model and predicts
whether a domain looks legitimate or DGA.
"""

from pathlib import Path

import numpy as np
import xgboost as xgb

from .features import DomainFeatureExtractor


# =========================================================
# PROJECT PATHS
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODEL_FILE = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dga_xgboost.json"
)


# =========================================================
# DGA MODEL
# =========================================================

class DomainScoreModel:
    """Loads and uses the trained DGA XGBoost model."""

    def __init__(self):
        """Initialize the ML model."""

        self.model = None
        self.trained = False

        self.feature_extractor = (
            DomainFeatureExtractor()
        )

        # -------------------------------------------------
        # LOAD TRAINED MODEL
        # -------------------------------------------------

        if MODEL_FILE.exists():

            try:

                self.model = xgb.XGBClassifier()

                self.model.load_model(
                    str(MODEL_FILE)
                )

                self.trained = True

                print(
                    "[ML] Trained DGA model loaded."
                )

                print(
                    f"[ML] Model: {MODEL_FILE}"
                )

            except Exception as error:

                print(
                    f"[ML] Could not load model: "
                    f"{error}"
                )

        else:

            print(
                "[ML] Trained model not found."
            )

    # -----------------------------------------------------
    # PREDICT
    # -----------------------------------------------------

    def predict(self, domain):
        """
        Predict whether a domain is legitimate or DGA.

        Returns:
            dict containing prediction and probability.
        """

        domain = str(domain).strip().lower()

        # -------------------------------------------------
        # MODEL NOT AVAILABLE
        # -------------------------------------------------

        if not self.trained:

            return {
                "domain": domain,
                "prediction": "UNKNOWN",
                "probability": None,
                "score": None,
                "trained": False,
            }

        # -------------------------------------------------
        # EXTRACT FEATURES
        # -------------------------------------------------

        features = (
            self.feature_extractor.extract(
                domain
            )
        )

        feature_array = np.asarray(
            [features],
            dtype=np.float32,
        )

        # -------------------------------------------------
        # PREDICTION
        # -------------------------------------------------

        prediction_value = int(
            self.model.predict(
                feature_array
            )[0]
        )

        probability_values = (
            self.model.predict_proba(
                feature_array
            )[0]
        )

        # Probability of DGA
        dga_probability = float(
            probability_values[1]
        )

        # -------------------------------------------------
        # RESULT
        # -------------------------------------------------

        if prediction_value == 1:

            prediction = "DGA"

            score = dga_probability

        else:

            prediction = "LEGIT"

            score = 1.0 - dga_probability

        return {
            "domain": domain,
            "prediction": prediction,
            "probability": dga_probability,
            "score": score,
            "trained": True,
            "features": features,
        }


# =========================================================
# TEST
# =========================================================

def test_model():
    """Test the trained DGA model."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - ML MODEL TEST")
    print("=" * 60)

    model = DomainScoreModel()

    # -----------------------------------------------------
    # TEST 1
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 1 - LEGITIMATE DOMAIN")
    print("-" * 60)

    domain = "google.com"

    result = model.predict(
        domain
    )

    print()
    print("Domain:")
    print(domain)

    print()
    print("ML Result:")

    print(
        f"Prediction  : "
        f"{result['prediction']}"
    )

    print(
        f"DGA Prob.   : "
        f"{result['probability']}"
    )

    print(
        f"Score       : "
        f"{result['score']}"
    )

    print(
        f"Model Ready : "
        f"{result['trained']}"
    )

    # -----------------------------------------------------
    # TEST 2
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 2 - DGA-LIKE DOMAIN")
    print("-" * 60)

    domain = "xjskq82mdk.com"

    result = model.predict(
        domain
    )

    print()
    print("Domain:")
    print(domain)

    print()
    print("ML Result:")

    print(
        f"Prediction  : "
        f"{result['prediction']}"
    )

    print(
        f"DGA Prob.   : "
        f"{result['probability']}"
    )

    print(
        f"Score       : "
        f"{result['score']}"
    )

    print(
        f"Model Ready : "
        f"{result['trained']}"
    )

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("ML MODEL TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_model()
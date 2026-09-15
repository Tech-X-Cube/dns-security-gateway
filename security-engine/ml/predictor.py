"""
DNS Security Gateway
XGBoost ML Predictor

Loads the trained XGBoost model and predicts whether
a DNS domain is BENIGN or SUSPICIOUS.
"""

from pathlib import Path
import math

from xgboost import XGBClassifier


# =========================================================
# PROJECT PATHS
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    PROJECT_ROOT
    / "models"
    / "xgboost_domain_model.json"
)


# =========================================================
# FEATURE FUNCTIONS
# =========================================================

def calculate_entropy(text):
    """Calculate Shannon entropy."""

    if not text:
        return 0.0

    frequency = {}

    for character in text:
        frequency[character] = (
            frequency.get(character, 0) + 1
        )

    length = len(text)

    entropy = 0.0

    for count in frequency.values():

        probability = count / length

        entropy -= (
            probability
            * math.log2(probability)
        )

    return entropy


def longest_consonant_run(text):
    """Find the longest consecutive consonant sequence."""

    vowels = set("aeiou")

    current = 0
    longest = 0

    for character in text:

        if (
            character.isalpha()
            and character not in vowels
        ):

            current += 1

            longest = max(
                longest,
                current
            )

        else:

            current = 0

    return longest


def extract_features(domain):
    """
    Extract exactly the same features used
    during XGBoost training.
    """

    domain = (
        domain
        .lower()
        .strip()
        .rstrip(".")
    )

    hostname = domain.replace(".", "")

    length = len(hostname)

    digits = sum(
        character.isdigit()
        for character in hostname
    )

    letters = sum(
        character.isalpha()
        for character in hostname
    )

    hyphens = hostname.count("-")

    vowels = sum(
        character in "aeiou"
        for character in hostname
    )

    consonants = sum(
        character.isalpha()
        and character not in "aeiou"
        for character in hostname
    )

    entropy = calculate_entropy(
        hostname
    )

    digit_ratio = (
        digits / length
        if length
        else 0
    )

    vowel_ratio = (
        vowels / letters
        if letters
        else 0
    )

    consonant_ratio = (
        consonants / letters
        if letters
        else 0
    )

    diversity = (
        len(set(hostname)) / length
        if length
        else 0
    )

    consonant_run = (
        longest_consonant_run(
            hostname
        )
    )

    return [
        length,
        digits,
        letters,
        hyphens,
        digit_ratio,
        entropy,
        vowels,
        consonants,
        vowel_ratio,
        consonant_ratio,
        consonant_run,
        diversity,
    ]


# =========================================================
# XGBOOST PREDICTOR
# =========================================================

class XGBoostDomainPredictor:
    """Predict domain risk using the trained XGBoost model."""

    def __init__(self):

        print(
            "[ML] Initializing XGBoost predictor..."
        )

        self.model = XGBClassifier()

        if not MODEL_PATH.exists():

            raise FileNotFoundError(
                f"XGBoost model not found: {MODEL_PATH}"
            )

        self.model.load_model(
            str(MODEL_PATH)
        )

        print(
            f"[ML] XGBoost model loaded: {MODEL_PATH}"
        )

    # =====================================================
    # PREDICT
    # =====================================================

    def predict(self, domain):
        """
        Predict whether a domain is benign or suspicious.
        """

        features = extract_features(
            domain
        )

        prediction = self.model.predict(
            [features]
        )

        probabilities = (
            self.model.predict_proba(
                [features]
            )[0]
        )

        predicted_class = int(
            prediction[0]
        )

        suspicious_probability = float(
            probabilities[1]
        )

        confidence = (
            max(probabilities)
            * 100
        )

        if predicted_class == 1:

            risk = "HIGH"

            status = "SUSPICIOUS"

        else:

            risk = "LOW"

            status = "BENIGN"

        result = {

            "domain": domain,

            "status": status,

            "risk": risk,

            "prediction": predicted_class,

            "suspicious_probability": round(
                suspicious_probability * 100,
                2
            ),

            "confidence": round(
                confidence,
                2
            ),

            "features": {

                "length": features[0],

                "digits": features[1],

                "letters": features[2],

                "hyphens": features[3],

                "digit_ratio": round(
                    features[4],
                    4
                ),

                "entropy": round(
                    features[5],
                    4
                ),

                "vowels": features[6],

                "consonants": features[7],

                "vowel_ratio": round(
                    features[8],
                    4
                ),

                "consonant_ratio": round(
                    features[9],
                    4
                ),

                "longest_consonant_run": features[10],

                "character_diversity": round(
                    features[11],
                    4
                ),
            }
        }

        print(
            f"[ML] {domain} -> "
            f"{status} "
            f"(confidence={confidence:.2f}%)"
        )

        return result


# =========================================================
# TEST
# =========================================================

def test_predictor():

    print("=" * 60)
    print("DNS SECURITY GATEWAY")
    print("XGBOOST ML PREDICTOR TEST")
    print("=" * 60)

    predictor = XGBoostDomainPredictor()

    test_domains = [

        "google.com",

        "example.com",

        "microsoft.com",

        "enikinikilesjh.com",

        "xj39akd92mql9283746.com",

        "cvyh1po636avyrsxebwbkn7.ddns.net",

    ]

    for domain in test_domains:

        print()
        print("-" * 60)

        result = predictor.predict(
            domain
        )

        print(
            f"Domain       : {result['domain']}"
        )

        print(
            f"Status       : {result['status']}"
        )

        print(
            f"Risk         : {result['risk']}"
        )

        print(
            f"Confidence   : "
            f"{result['confidence']}%"
        )

        print(
            f"Suspicious % : "
            f"{result['suspicious_probability']}%"
        )

    print()
    print("=" * 60)
    print("XGBOOST ML PREDICTOR TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    test_predictor()
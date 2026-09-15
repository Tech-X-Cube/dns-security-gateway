"""
DNS Security Gateway
XGBoost Model Training

Creates a small MVP training dataset from domain
characteristics and trains an XGBoost classifier.

Label:
    0 = BENIGN
    1 = SUSPICIOUS
"""

from pathlib import Path
import random
import math

import numpy as np
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report


# =========================================================
# PATHS
# =========================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parents[2]
)

MODEL_DIR = PROJECT_ROOT / "models"

MODEL_DIR.mkdir(
    parents=True,
    exist_ok=True
)

MODEL_PATH = (
    MODEL_DIR
    / "xgboost_domain_model.json"
)


# =========================================================
# FEATURE EXTRACTION
# =========================================================

def calculate_entropy(text):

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

    vowels = set("aeiou")

    current = 0
    longest = 0

    for character in text:

        if character.isalpha() and character not in vowels:

            current += 1

            longest = max(
                longest,
                current
            )

        else:

            current = 0

    return longest


def extract_features(domain):

    domain = domain.lower().strip().rstrip(".")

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
# DATASET
# =========================================================

BENIGN_DOMAINS = [

    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "facebook.com",
    "youtube.com",
    "github.com",
    "stackoverflow.com",
    "wikipedia.org",
    "example.com",
    "python.org",
    "mozilla.org",
    "cloudflare.com",
    "linkedin.com",
    "reddit.com",
    "instagram.com",
    "netflix.com",
    "openai.com",
    "ubuntu.com",
    "oracle.com",

]


SUSPICIOUS_DOMAINS = [

    "xj39akd92mql9283746.com",
    "cvyh1po636avyrsxebwbkn7.ddns.net",
    "q9x7k2m8z1p4.com",
    "a8f39dk2.example.net",
    "k29fj30x.example.net",
    "p91kd82m.example.net",
    "x73md91q.example.net",
    "q82jf30k.example.net",
    "m19dk72p.example.net",
    "z82ks91d.example.net",
    "r72jf20x.example.net",
    "b39kd82m.example.net",
    "n20fj73q.example.net",
    "w82kd91p.example.net",
    "t73mx20k.example.net",
    "h39jf82d.example.net",
    "y20kd73m.example.net",
    "c91fj82q.example.net",
    "9x8k7m6q5p4r3.com",
    "a91k82z73m20.com",
    "x7q9m2k8p1z6.com",
    "v83j29k71x5m.com",
    "q91x73m82k20.com",
    "z8k2m9x7q1p3.com",

]


# =========================================================
# GENERATE VARIATIONS
# =========================================================

def generate_synthetic_domains():

    domains = []

    # Benign variations
    for domain in BENIGN_DOMAINS:

        domains.append(
            (domain, 0)
        )

        label, tld = domain.split(
            ".",
            1
        )

        domains.append(
            (
                f"www.{label}.{tld}",
                0
            )
        )

    # Suspicious variations
    for domain in SUSPICIOUS_DOMAINS:

        domains.append(
            (domain, 1)
        )

    random.seed(42)

    # Generate random DGA-like labels
    alphabet = (
        "abcdefghijklmnopqrstuvwxyz"
    )

    digits = "0123456789"

    for _ in range(300):

        length = random.randint(
            16,
            30
        )

        label = ""

        for _ in range(length):

            if random.random() < 0.25:

                label += random.choice(
                    digits
                )

            else:

                label += random.choice(
                    alphabet
                )

        domains.append(
            (
                label + ".com",
                1
            )
        )

    # Generate normal-looking domains
    prefixes = [
        "mail",
        "shop",
        "news",
        "blog",
        "api",
        "docs",
        "portal",
        "service",
        "account",
    ]

    names = [
        "alpha",
        "green",
        "cloud",
        "secure",
        "market",
        "digital",
        "tech",
        "global",
        "network",
        "systems",
    ]

    for _ in range(300):

        prefix = random.choice(
            prefixes
        )

        name = random.choice(
            names
        )

        number = random.randint(
            1,
            999
        )

        domain = (
            f"{prefix}{name}{number}.com"
        )

        domains.append(
            (
                domain,
                0
            )
        )

    return domains


# =========================================================
# TRAIN MODEL
# =========================================================

def train():

    print("=" * 60)
    print("DNS SECURITY GATEWAY")
    print("XGBOOST MODEL TRAINING")
    print("=" * 60)

    dataset = (
        generate_synthetic_domains()
    )

    X = []
    y = []

    for domain, label in dataset:

        X.append(
            extract_features(domain)
        )

        y.append(label)

    X = np.array(
        X,
        dtype=np.float32
    )

    y = np.array(
        y,
        dtype=np.int32
    )

    print()
    print(
        f"[ML] Dataset samples: {len(X)}"
    )

    print(
        f"[ML] Benign samples: {sum(y == 0)}"
    )

    print(
        f"[ML] Suspicious samples: {sum(y == 1)}"
    )

    # -----------------------------------------------------
    # TRAIN / TEST SPLIT
    # -----------------------------------------------------

    X_train, X_test, y_train, y_test = (
        train_test_split(
            X,
            y,
            test_size=0.20,
            random_state=42,
            stratify=y
        )
    )

    print()
    print(
        f"[ML] Training samples: {len(X_train)}"
    )

    print(
        f"[ML] Testing samples: {len(X_test)}"
    )

    # -----------------------------------------------------
    # XGBOOST
    # -----------------------------------------------------

    model = XGBClassifier(

        n_estimators=150,

        max_depth=5,

        learning_rate=0.08,

        subsample=0.9,

        colsample_bytree=0.9,

        objective="binary:logistic",

        eval_metric="logloss",

        random_state=42,

    )

    print()
    print("[ML] Training XGBoost model...")

    model.fit(
        X_train,
        y_train
    )

    # -----------------------------------------------------
    # EVALUATION
    # -----------------------------------------------------

    predictions = model.predict(
        X_test
    )

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    print()
    print(
        f"[ML] Test Accuracy: {accuracy * 100:.2f}%"
    )

    print()
    print("[ML] Classification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "BENIGN",
                "SUSPICIOUS"
            ]
        )
    )

    # -----------------------------------------------------
    # SAVE MODEL
    # -----------------------------------------------------

    model.save_model(
        str(MODEL_PATH)
    )

    print()
    print(
        "[ML] Model saved successfully."
    )

    print(
        f"[ML] Model path: {MODEL_PATH}"
    )

    print()
    print("=" * 60)
    print("XGBOOST TRAINING COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    train()
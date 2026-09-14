"""
DNS Security Gateway
DGA Detector

Detects suspicious domain names using basic
domain-name characteristics.

This is a heuristic detector for the MVP.
The ML model will be added later.
"""

import math
import re


class DGADetector:
    """Detect potentially algorithmically generated domains."""

    def __init__(self):
        """Initialize the DGA detector."""

        print("[DGA] DGA Detector initialized.")

    # =====================================================
    # DOMAIN NORMALIZATION
    # =====================================================

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if domain is None:
            return ""

        domain = str(domain).strip().lower()

        return domain.rstrip(".")

    # =====================================================
    # ENTROPY
    # =====================================================

    def calculate_entropy(self, text):
        """
        Calculate Shannon entropy of a string.

        Higher entropy generally means the characters
        are more random.
        """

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

            entropy -= probability * math.log2(
                probability
            )

        return entropy

    # =====================================================
    # DOMAIN FEATURES
    # =====================================================

    def extract_features(self, domain):
        """
        Extract basic DGA-related features.

        Returns:
            dict containing domain characteristics.
        """

        domain = self.normalize_domain(domain)

        if not domain:

            return {
                "domain": "",
                "length": 0,
                "digit_count": 0,
                "letter_count": 0,
                "hyphen_count": 0,
                "digit_ratio": 0.0,
                "entropy": 0.0,
            }

        # Remove dots for character analysis.
        hostname = domain.replace(".", "")

        digit_count = sum(
            character.isdigit()
            for character in hostname
        )

        letter_count = sum(
            character.isalpha()
            for character in hostname
        )

        hyphen_count = hostname.count("-")

        length = len(hostname)

        digit_ratio = (
            digit_count / length
            if length > 0
            else 0.0
        )

        entropy = self.calculate_entropy(
            hostname
        )

        return {
            "domain": domain,
            "length": length,
            "digit_count": digit_count,
            "letter_count": letter_count,
            "hyphen_count": hyphen_count,
            "digit_ratio": round(
                digit_ratio,
                4
            ),
            "entropy": round(
                entropy,
                4
            ),
        }

    # =====================================================
    # DGA CHECK
    # =====================================================

    def check_domain(self, domain):
        """
        Analyze a domain for suspicious DGA characteristics.

        Returns:
            dict containing risk level, score and features.
        """

        domain = self.normalize_domain(domain)

        if not domain:

            return {
                "domain": "",
                "is_suspicious": True,
                "risk": "HIGH",
                "score": 100,
                "reason": "Empty domain",
                "features": {},
            }

        features = self.extract_features(
            domain
        )

        score = 0
        reasons = []

        # -------------------------------------------------
        # LONG DOMAIN
        # -------------------------------------------------

        if features["length"] >= 30:

            score += 25

            reasons.append(
                "Unusually long domain"
            )

        # -------------------------------------------------
        # HIGH DIGIT RATIO
        # -------------------------------------------------

        if features["digit_ratio"] >= 0.30:

            score += 25

            reasons.append(
                "High digit ratio"
            )

        # -------------------------------------------------
        # HIGH ENTROPY
        # -------------------------------------------------

        if features["entropy"] >= 3.8:

            score += 25

            reasons.append(
                "High character randomness"
            )

        # -------------------------------------------------
        # EXCESSIVE HYPHENS
        # -------------------------------------------------

        if features["hyphen_count"] >= 3:

            score += 10

            reasons.append(
                "Multiple hyphens"
            )

        # -------------------------------------------------
        # RANDOM-LOOKING LABEL
        # -------------------------------------------------

        labels = domain.split(".")

        if labels:

            main_label = labels[0]

            if (
                len(main_label) >= 16
                and re.search(
                    r"[a-z]",
                    main_label
                )
                and re.search(
                    r"[0-9]",
                    main_label
                )
            ):

                score += 15

                reasons.append(
                    "Random-looking domain label"
                )

        # -------------------------------------------------
        # LIMIT SCORE
        # -------------------------------------------------

        score = min(
            score,
            100
        )

        # -------------------------------------------------
        # RISK LEVEL
        # -------------------------------------------------

        if score >= 60:

            risk = "HIGH"

        elif score >= 30:

            risk = "MEDIUM"

        else:

            risk = "LOW"

        is_suspicious = score >= 60

        if reasons:

            reason = "; ".join(
                reasons
            )

        else:

            reason = (
                "No strong DGA characteristics detected"
            )

        result = {
            "domain": domain,
            "is_suspicious": is_suspicious,
            "risk": risk,
            "score": score,
            "reason": reason,
            "features": features,
        }

        print(
            f"[DGA] {domain} -> "
            f"{risk} ({score})"
        )

        return result


# =========================================================
# TEST
# =========================================================

def test_dga_detector():
    """Test the DGA detector."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - DGA DETECTOR TEST")
    print("=" * 60)

    detector = DGADetector()

    # -----------------------------------------------------
    # TEST 1 - NORMAL DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 1 - NORMAL DOMAIN")
    print("=" * 60)

    result = detector.check_domain(
        "example.com"
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 2 - SUSPICIOUS DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 2 - SUSPICIOUS DOMAIN")
    print("=" * 60)

    result = detector.check_domain(
        "xj39akd92mql9283746.com"
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 3 - NORMALIZATION
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - DOMAIN NORMALIZATION")
    print("=" * 60)

    result = detector.check_domain(
        "Example.COM."
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("DGA DETECTOR TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_dga_detector()
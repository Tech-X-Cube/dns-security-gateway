"""
DNS Security Gateway
Advanced Heuristic DGA Detector

Detects suspicious domain names using multiple
domain-name characteristics.

This detector is designed for the DNS Security
Gateway MVP and works without requiring an
external ML model.

Signals considered:

1. Domain/label length
2. Character entropy
3. Digit ratio
4. Vowel/consonant balance
5. Consonant runs
6. Character diversity
7. Random-looking labels
8. Repeated characters
9. Suspicious alphanumeric mixing
10. TLD/domain structure

The detector intentionally uses multiple signals
instead of blocking domains simply because they
are unknown.
"""

import math
import re
from collections import Counter


class DGADetector:
    """Detect potentially algorithmically generated domains."""

    def __init__(self):
        print("[DGA] Advanced DGA Detector initialized.")

    # =====================================================
    # DOMAIN NORMALIZATION
    # =====================================================

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if domain is None:
            return ""

        domain = str(domain).strip().lower()

        # Remove trailing DNS dot.
        domain = domain.rstrip(".")

        # Remove accidental protocol.
        if domain.startswith("http://"):
            domain = domain[7:]

        elif domain.startswith("https://"):
            domain = domain[8:]

        # Remove accidental path.
        domain = domain.split("/")[0]

        return domain

    # =====================================================
    # ENTROPY
    # =====================================================

    def calculate_entropy(self, text):
        """Calculate Shannon entropy."""

        if not text:
            return 0.0

        counter = Counter(text)

        length = len(text)

        entropy = 0.0

        for count in counter.values():

            probability = count / length

            entropy -= (
                probability
                * math.log2(probability)
            )

        return entropy

    # =====================================================
    # VOWELS
    # =====================================================

    def count_vowels(self, text):
        """Count vowels."""

        return sum(
            character in "aeiou"
            for character in text.lower()
        )

    # =====================================================
    # CONSONANTS
    # =====================================================

    def count_consonants(self, text):
        """Count alphabetic consonants."""

        return sum(
            character.isalpha()
            and character not in "aeiou"
            for character in text.lower()
        )

    # =====================================================
    # LONGEST CONSONANT RUN
    # =====================================================

    def longest_consonant_run(self, text):
        """Find the longest consecutive consonant sequence."""

        longest = 0
        current = 0

        for character in text.lower():

            if (
                character.isalpha()
                and character not in "aeiou"
            ):

                current += 1

                longest = max(
                    longest,
                    current
                )

            else:
                current = 0

        return longest

    # =====================================================
    # CHARACTER DIVERSITY
    # =====================================================

    def character_diversity(self, text):
        """Calculate unique-character ratio."""

        if not text:
            return 0.0

        unique = len(set(text))

        return unique / len(text)

    # =====================================================
    # DOMAIN FEATURES
    # =====================================================

    def extract_features(self, domain):
        """Extract DGA-related features."""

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
                "vowel_count": 0,
                "consonant_count": 0,
                "vowel_ratio": 0.0,
                "consonant_ratio": 0.0,
                "longest_consonant_run": 0,
                "character_diversity": 0.0,
            }

        # Use the complete hostname without dots.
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
            if length
            else 0.0
        )

        entropy = self.calculate_entropy(
            hostname
        )

        vowel_count = self.count_vowels(
            hostname
        )

        consonant_count = self.count_consonants(
            hostname
        )

        alphabetic_count = (
            vowel_count
            + consonant_count
        )

        vowel_ratio = (
            vowel_count / alphabetic_count
            if alphabetic_count
            else 0.0
        )

        consonant_ratio = (
            consonant_count / alphabetic_count
            if alphabetic_count
            else 0.0
        )

        longest_consonant_run = (
            self.longest_consonant_run(
                hostname
            )
        )

        diversity = self.character_diversity(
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
            "vowel_count": vowel_count,
            "consonant_count": consonant_count,
            "vowel_ratio": round(
                vowel_ratio,
                4
            ),
            "consonant_ratio": round(
                consonant_ratio,
                4
            ),
            "longest_consonant_run": (
                longest_consonant_run
            ),
            "character_diversity": round(
                diversity,
                4
            ),
        }

    # =====================================================
    # RANDOM-LOOKING LABEL
    # =====================================================

    def analyze_label(self, label):
        """
        Analyze the main domain label.

        Returns a collection of heuristic signals.
        """

        label = label.lower()

        if not label:

            return {
                "score": 0,
                "reasons": [],
            }

        score = 0

        reasons = []

        length = len(label)

        letters = sum(
            character.isalpha()
            for character in label
        )

        digits = sum(
            character.isdigit()
            for character in label
        )

        vowels = self.count_vowels(
            label
        )

        consonants = self.count_consonants(
            label
        )

        entropy = self.calculate_entropy(
            label
        )

        diversity = self.character_diversity(
            label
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

        consonant_run = (
            self.longest_consonant_run(
                label
            )
        )

        # -------------------------------------------------
        # 1. VERY LONG LABEL
        # -------------------------------------------------

        if length >= 25:

            score += 25

            reasons.append(
                "Very long domain label"
            )

        elif length >= 18:

            score += 12

            reasons.append(
                "Long domain label"
            )

        # -------------------------------------------------
        # 2. HIGH ENTROPY
        # -------------------------------------------------

        if length >= 14 and entropy >= 3.7:

            score += 25

            reasons.append(
                "High character entropy"
            )

        elif length >= 12 and entropy >= 3.4:

            score += 12

            reasons.append(
                "Elevated character entropy"
            )

        # -------------------------------------------------
        # 3. DIGIT MIXING
        # -------------------------------------------------

        if digits >= 4 and digit_ratio >= 0.20:

            score += 25

            reasons.append(
                "Suspicious digit pattern"
            )

        elif digits >= 2 and length >= 12:

            score += 10

            reasons.append(
                "Mixed alphanumeric pattern"
            )

        # -------------------------------------------------
        # 4. LOW VOWEL RATIO
        # -------------------------------------------------

        if (
            length >= 12
            and letters >= 10
            and vowel_ratio < 0.20
        ):

            score += 15

            reasons.append(
                "Unusual vowel-consonant balance"
            )

        # -------------------------------------------------
        # 5. EXTENDED CONSONANT RUN
        # -------------------------------------------------

        if consonant_run >= 6:

            score += 15

            reasons.append(
                "Unusual consonant sequence"
            )

        elif consonant_run >= 5 and length >= 12:

            score += 8

            reasons.append(
                "Long consonant sequence"
            )

        # -------------------------------------------------
        # 6. CHARACTER DIVERSITY
        # -------------------------------------------------

        if (
            length >= 14
            and diversity >= 0.70
            and entropy >= 3.2
        ):

            score += 10

            reasons.append(
                "High character diversity"
            )

        # -------------------------------------------------
        # 7. RANDOM ALPHABETIC LABEL
        # -------------------------------------------------

        if (
            length >= 13
            and letters >= 12
            and vowels >= 2
            and consonants >= 7
            and entropy >= 3.0
        ):

            score += 15

            reasons.append(
                "Random-looking alphabetic label"
            )

        # -------------------------------------------------
        # 8. ALTERNATING ALPHANUMERIC PATTERN
        # -------------------------------------------------

        if length >= 10:

            alternating = 0

            for index in range(
                1,
                len(label)
            ):

                previous = label[index - 1]
                current = label[index]

                if (
                    previous.isalpha()
                    and current.isdigit()
                ) or (
                    previous.isdigit()
                    and current.isalpha()
                ):

                    alternating += 1

            if alternating >= 4:

                score += 15

                reasons.append(
                    "Highly alternating alphanumeric pattern"
                )

        # -------------------------------------------------
        # 9. REPEATED CHARACTER PATTERN
        # -------------------------------------------------

        if length >= 12:

            repeated_pairs = 0

            for index in range(
                len(label) - 1
            ):

                if (
                    label[index]
                    == label[index + 1]
                ):

                    repeated_pairs += 1

            if repeated_pairs >= 3:

                score += 8

                reasons.append(
                    "Unusual repeated-character pattern"
                )

        # -------------------------------------------------
        # LIMIT
        # -------------------------------------------------

        score = min(
            score,
            100
        )

        return {
            "score": score,
            "reasons": reasons,
        }

    # =====================================================
    # DGA CHECK
    # =====================================================

    def check_domain(self, domain):
        """Analyze a domain for DGA characteristics."""

        domain = self.normalize_domain(
            domain
        )

        # -------------------------------------------------
        # EMPTY DOMAIN
        # -------------------------------------------------

        if not domain:

            return {
                "domain": "",
                "is_suspicious": True,
                "risk": "HIGH",
                "score": 100,
                "reason": "Empty domain",
                "features": {},
            }

        # -------------------------------------------------
        # FEATURES
        # -------------------------------------------------

        features = self.extract_features(
            domain
        )

        labels = domain.split(".")

        # Main hostname label.
        main_label = (
            labels[0]
            if labels
            else ""
        )

        label_analysis = self.analyze_label(
            main_label
        )

        score = label_analysis["score"]

        reasons = list(
            label_analysis["reasons"]
        )

        # -------------------------------------------------
        # WHOLE-DOMAIN SIGNALS
        # -------------------------------------------------

        # Excessive hyphens.
        if features["hyphen_count"] >= 3:

            score += 10

            reasons.append(
                "Multiple hyphens"
            )

        # Very high complete-domain entropy.
        if (
            features["length"] >= 20
            and features["entropy"] >= 4.0
        ):

            score += 15

            reasons.append(
                "Very high domain entropy"
            )

        # High digit ratio.
        if (
            features["length"] >= 12
            and features["digit_ratio"] >= 0.30
        ):

            score += 15

            reasons.append(
                "High digit ratio"
            )

        # -------------------------------------------------
        # SPECIAL CASE:
        # LONG RANDOM-LOOKING LETTER-ONLY DOMAIN
        #
        # This is the important fix for domains such as:
        #
        # enikinikilesjh.com
        # -------------------------------------------------

        if (
            len(main_label) >= 14
            and main_label.isalpha()
            and features["entropy"] >= 3.0
            and features["character_diversity"] >= 0.50
            and features["consonant_count"] >= 6
        ):

            score += 20

            reasons.append(
                "Unusual long random-looking alphabetic domain"
            )

        # -------------------------------------------------
        # REMOVE DUPLICATE REASONS
        # -------------------------------------------------

        unique_reasons = []

        for reason in reasons:

            if reason not in unique_reasons:

                unique_reasons.append(
                    reason
                )

        reasons = unique_reasons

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

        # Suspicious threshold.
        is_suspicious = score >= 60

        # -------------------------------------------------
        # REASON
        # -------------------------------------------------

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

    print("=" * 60)
    print(
        "DNS SECURITY GATEWAY - "
        "ADVANCED DGA DETECTOR TEST"
    )
    print("=" * 60)

    detector = DGADetector()

    test_domains = [
        "google.com",
        "microsoft.com",
        "example.com",
        "enikinikilesjh.com",
        "xj39akd92mql9283746.com",
        "cvyh1po636avyrsxebwbkn7.ddns.net",
        "abcdefghijklmno.com",
    ]

    for domain in test_domains:

        print()
        print("-" * 60)

        result = detector.check_domain(
            domain
        )

        print(
            f"Domain : {domain}"
        )

        print(
            f"Risk   : {result['risk']}"
        )

        print(
            f"Score  : {result['score']}"
        )

        print(
            f"Reason : {result['reason']}"
        )

    print()
    print("=" * 60)
    print(
        "ADVANCED DGA DETECTOR TEST COMPLETE"
    )
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_dga_detector()
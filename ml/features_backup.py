"""
DNS Security Gateway
ML Feature Extraction

Converts a domain name into numerical features
that can be used by the machine-learning model.
"""

import math
from collections import Counter


class DomainFeatureExtractor:
    """Extract machine-learning features from domain names."""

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
    ]

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if domain is None:
            return ""

        return str(domain).strip().lower().rstrip(".")

    def calculate_entropy(self, domain):
        """Calculate Shannon entropy of the domain."""

        if not domain:
            return 0.0

        counter = Counter(domain)
        length = len(domain)

        entropy = 0.0

        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)

        return entropy

    def extract(self, domain):
        """
        Extract numerical features from a domain.

        Returns:
            list[float]: Feature values.
        """

        domain = self.normalize_domain(domain)

        if not domain:
            return [0.0] * len(self.FEATURE_NAMES)

        letters = 0
        digits = 0
        hyphens = 0
        dots = 0
        vowels = 0

        for character in domain:

            if character.isalpha():
                letters += 1

                if character in "aeiou":
                    vowels += 1

            elif character.isdigit():
                digits += 1

            elif character == "-":
                hyphens += 1

            elif character == ".":
                dots += 1

        length = len(domain)

        consonants = letters - vowels

        digit_ratio = digits / length if length else 0.0

        vowel_ratio = vowels / letters if letters else 0.0

        unique_characters = len(set(domain))

        entropy = self.calculate_entropy(domain)

        labels = domain.split(".")

        longest_label = max(
            (len(label) for label in labels),
            default=0
        )

        return [
            float(length),
            float(digits),
            float(letters),
            float(hyphens),
            float(dots),
            float(vowels),
            float(consonants),
            float(digit_ratio),
            float(vowel_ratio),
            float(unique_characters),
            float(entropy),
            float(longest_label),
        ]

    def extract_dict(self, domain):
        """
        Extract features as a dictionary.

        Useful for debugging and understanding
        what the ML model sees.
        """

        values = self.extract(domain)

        return dict(
            zip(
                self.FEATURE_NAMES,
                values
            )
        )


def test_feature_extractor():
    """Test the feature extractor."""

    print("=" * 60)
    print("DOMAIN FEATURE EXTRACTOR TEST")
    print("=" * 60)

    extractor = DomainFeatureExtractor()

    domains = [
        "google.com",
        "example.com",
        "xjskq82mdk.com",
    ]

    for domain in domains:

        print()
        print("-" * 60)
        print(f"Domain: {domain}")

        features = extractor.extract_dict(domain)

        for name, value in features.items():
            print(f"{name:20}: {value}")

    print()
    print("=" * 60)
    print("FEATURE EXTRACTION TEST COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    test_feature_extractor()
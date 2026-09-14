"""
DNS Security Gateway
DGA Feature Extraction

Extracts lexical features from domain names
for DGA detection.
"""

import math
import re
from collections import Counter


class DomainFeatureExtractor:
    """Extracts numerical features from domain names."""

    def __init__(self):
        """Initialize the feature extractor."""

        print("[FEATURES] Domain Feature Extractor initialized.")

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if domain is None:
            return ""

        return (
            str(domain)
            .strip()
            .lower()
            .rstrip(".")
        )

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

    def calculate_consecutive_consonants(self, text):
        """Find the longest sequence of consonants."""

        vowels = set("aeiou")
        longest = 0
        current = 0

        for character in text:

            if character.isalpha() and character not in vowels:
                current += 1
                longest = max(longest, current)

            else:
                current = 0

        return longest

    def calculate_consecutive_digits(self, text):
        """Find the longest sequence of digits."""

        longest = 0
        current = 0

        for character in text:

            if character.isdigit():
                current += 1
                longest = max(longest, current)

            else:
                current = 0

        return longest

    def calculate_repeated_characters(self, text):
        """Count repeated adjacent characters."""

        if len(text) < 2:
            return 0

        count = 0

        for index in range(1, len(text)):

            if text[index] == text[index - 1]:
                count += 1

        return count

    def extract(self, domain):
        """
        Extract DGA detection features.

        Returns:
            list[float]: Numerical feature vector.
        """

        domain = self.normalize_domain(domain)

        if not domain:
            return [0.0] * 22

        # Remove dots for character-level analysis.
        characters = domain.replace(".", "")

        length = len(characters)

        digit_count = sum(
            character.isdigit()
            for character in characters
        )

        letter_count = sum(
            character.isalpha()
            for character in characters
        )

        hyphen_count = domain.count("-")

        dot_count = domain.count(".")

        vowel_count = sum(
            character in "aeiou"
            for character in characters
            if character.isalpha()
        )

        consonant_count = sum(
            character.isalpha()
            and character not in "aeiou"
            for character in characters
        )

        digit_ratio = (
            digit_count / length
            if length > 0
            else 0.0
        )

        vowel_ratio = (
            vowel_count / letter_count
            if letter_count > 0
            else 0.0
        )

        unique_characters = len(
            set(characters)
        )

        unique_ratio = (
            unique_characters / length
            if length > 0
            else 0.0
        )

        entropy = self.calculate_entropy(
            characters
        )

        labels = domain.split(".")

        longest_label = max(
            (len(label) for label in labels),
            default=0
        )

        average_label_length = (
            sum(len(label) for label in labels)
            / len(labels)
            if labels
            else 0.0
        )

        subdomain_count = max(
            len(labels) - 2,
            0
        )

        consecutive_consonants = (
            self.calculate_consecutive_consonants(
                characters
            )
        )

        consecutive_digits = (
            self.calculate_consecutive_digits(
                characters
            )
        )

        repeated_characters = (
            self.calculate_repeated_characters(
                characters
            )
        )

        # Character composition.
        letter_ratio = (
            letter_count / length
            if length > 0
            else 0.0
        )

        hyphen_ratio = (
            hyphen_count / len(domain)
            if len(domain) > 0
            else 0.0
        )

        # Numeric density.
        alphanumeric_count = sum(
            character.isalnum()
            for character in characters
        )

        alphanumeric_ratio = (
            alphanumeric_count / length
            if length > 0
            else 0.0
        )

        # Domain contains suspicious numeric-heavy pattern.
        digit_heavy = (
            1.0
            if digit_ratio >= 0.30
            else 0.0
        )

        # Domain contains unusually long first label.
        long_first_label = (
            1.0
            if labels
            and len(labels[0]) >= 20
            else 0.0
        )

        return [
            float(length),
            float(digit_count),
            float(letter_count),
            float(hyphen_count),
            float(dot_count),
            float(vowel_count),
            float(consonant_count),
            float(digit_ratio),
            float(vowel_ratio),
            float(unique_characters),
            float(entropy),
            float(longest_label),

            # New features
            float(unique_ratio),
            float(average_label_length),
            float(subdomain_count),
            float(consecutive_consonants),
            float(consecutive_digits),
            float(repeated_characters),
            float(letter_ratio),
            float(hyphen_ratio),
            float(alphanumeric_ratio),
            float(digit_heavy + long_first_label),
        ]


def extract_features(domain):
    """
    Convenience function for extracting features.

    Used by other ML components.
    """

    extractor = DomainFeatureExtractor()

    return extractor.extract(domain)


def test_feature_extractor():
    """Test feature extraction."""

    print("=" * 60)
    print("DOMAIN FEATURE EXTRACTOR TEST")
    print("=" * 60)

    extractor = DomainFeatureExtractor()

    test_domains = [
        "google.com",
        "example.com",
        "xjskq82mdk.com",
        "cvyh1po636avyrsxebwbkn7.ddns.net",
    ]

    for domain in test_domains:

        print()
        print("-" * 60)
        print(f"Domain: {domain}")
        print("-" * 60)

        features = extractor.extract(
            domain
        )

        print(
            f"Feature count: {len(features)}"
        )

        for index, value in enumerate(
            features,
            start=1
        ):

            print(
                f"Feature {index:02d}: {value}"
            )

    print()
    print("=" * 60)
    print("FEATURE EXTRACTION TEST COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    test_feature_extractor()
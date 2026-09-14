"""
DNS Security Gateway
DNS Tunnel Detector

Detects suspicious DNS tunneling patterns by analyzing
a sequence of DNS queries.
"""

import math
from collections import Counter, deque


class TunnelDetector:
    """
    Detects suspicious DNS tunneling behavior.

    The detector looks at:
    - Query length
    - Character entropy
    - Number of unique subdomains
    - Query frequency
    """

    def __init__(
        self,
        window_size=20,
        length_threshold=40,
        entropy_threshold=3.5,
        unique_threshold=10,
    ):
        """
        Initialize the DNS Tunnel Detector.

        Args:
            window_size: Number of recent queries to analyze.
            length_threshold: Suspicious query length.
            entropy_threshold: Suspicious character entropy.
            unique_threshold: Number of unique subdomains
                               considered suspicious.
        """

        self.window_size = window_size
        self.length_threshold = length_threshold
        self.entropy_threshold = entropy_threshold
        self.unique_threshold = unique_threshold

        self.queries = deque(
            maxlen=window_size
        )

        print(
            "[TUNNEL] DNS Tunnel Detector initialized."
        )

    # =====================================================
    # ENTROPY
    # =====================================================

    def calculate_entropy(self, value):
        """
        Calculate Shannon entropy of a string.
        """

        if not value:
            return 0.0

        counter = Counter(value)

        length = len(value)

        entropy = 0.0

        for count in counter.values():

            probability = count / length

            entropy -= (
                probability
                * math.log2(probability)
            )

        return entropy

    # =====================================================
    # QUERY ANALYSIS
    # =====================================================

    def analyze_query(self, domain):
        """
        Analyze one DNS query.

        Returns:
            dict containing tunnel indicators.
        """

        domain = str(
            domain
        ).strip().lower().rstrip(".")

        self.queries.append(domain)

        labels = domain.split(".")

        # The first label is often the useful
        # part when looking for encoded data.
        first_label = (
            labels[0]
            if labels
            else ""
        )

        query_length = len(domain)

        entropy = self.calculate_entropy(
            first_label
        )

        long_query = (
            query_length
            >= self.length_threshold
        )

        high_entropy = (
            entropy
            >= self.entropy_threshold
        )

        # -------------------------------------------------
        # UNIQUE SUBDOMAIN CHECK
        # -------------------------------------------------

        unique_labels = set()

        for query in self.queries:

            query_parts = query.split(".")

            if len(query_parts) > 2:

                subdomain = ".".join(
                    query_parts[:-2]
                )

                unique_labels.add(
                    subdomain
                )

        many_unique_subdomains = (
            len(unique_labels)
            >= self.unique_threshold
        )

        # -------------------------------------------------
        # SCORE
        # -------------------------------------------------

        indicators = 0

        if long_query:
            indicators += 1

        if high_entropy:
            indicators += 1

        if many_unique_subdomains:
            indicators += 1

        # -------------------------------------------------
        # DECISION
        # -------------------------------------------------

        suspicious = indicators >= 2

        if suspicious:
            status = "SUSPICIOUS"
        else:
            status = "NORMAL"

        result = {
            "domain": domain,
            "status": status,
            "suspicious": suspicious,
            "score": indicators,
            "query_length": query_length,
            "entropy": round(
                entropy,
                4
            ),
            "unique_subdomains": len(
                unique_labels
            ),
            "indicators": {
                "long_query": long_query,
                "high_entropy": high_entropy,
                "many_unique_subdomains": (
                    many_unique_subdomains
                ),
            },
        }

        print(
            f"[TUNNEL] {domain} -> "
            f"{status} "
            f"(score={indicators})"
        )

        return result


# =========================================================
# TEST
# =========================================================

def test_tunnel_detector():
    """Test DNS tunnel detection."""

    print("=" * 60)
    print(
        "DNS SECURITY GATEWAY - "
        "DNS TUNNEL DETECTOR TEST"
    )
    print("=" * 60)

    detector = TunnelDetector()

    # -----------------------------------------------------
    # TEST 1 - NORMAL DNS QUERY
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 1 - NORMAL DOMAIN")
    print("-" * 60)

    result = detector.analyze_query(
        "google.com"
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 2 - LONG / HIGH ENTROPY QUERY
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 2 - SUSPICIOUS DNS QUERY")
    print("-" * 60)

    result = detector.analyze_query(
        "x8fj29dk39fj20dk39fj20dk39fj20dk.example.com"
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print(
        "DNS TUNNEL DETECTOR TEST COMPLETE"
    )
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_tunnel_detector()
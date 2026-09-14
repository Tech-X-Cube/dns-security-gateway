"""
DNS Security Gateway
DNS Tunnel Detector

Analyzes DNS query patterns to identify possible
DNS tunneling activity.
"""

import math
from collections import Counter, defaultdict, deque


class TunnelDetector:
    """
    Detects suspicious DNS tunneling patterns.

    Signals:
    1. Long DNS labels
    2. High character entropy
    3. Many unique subdomains
    4. High query frequency
    5. Repeated queries to the same parent domain
    """

    def __init__(
        self,
        window_size=20,
        length_threshold=40,
        entropy_threshold=3.5,
        unique_threshold=8,
        frequency_threshold=12,
    ):
        """Initialize the tunnel detector."""

        self.window_size = window_size
        self.length_threshold = length_threshold
        self.entropy_threshold = entropy_threshold
        self.unique_threshold = unique_threshold
        self.frequency_threshold = frequency_threshold

        # Recent DNS queries.
        self.queries = deque(
            maxlen=window_size
        )

        # Queries grouped by parent domain.
        self.domain_history = defaultdict(
            lambda: deque(maxlen=window_size)
        )

        print(
            "[TUNNEL] DNS Tunnel Detector initialized."
        )

    # =====================================================
    # ENTROPY
    # =====================================================

    def calculate_entropy(self, value):
        """Calculate Shannon entropy."""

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
    # PARENT DOMAIN
    # =====================================================

    def get_parent_domain(self, domain):
        """
        Get the parent domain.

        Example:

        abc.example.com
        -> example.com
        """

        parts = domain.split(".")

        if len(parts) < 2:
            return domain

        return ".".join(parts[-2:])

    # =====================================================
    # QUERY ANALYSIS
    # =====================================================

    def analyze_query(self, domain):
        """
        Analyze one DNS query while maintaining
        recent traffic history.
        """

        domain = str(
            domain
        ).strip().lower().rstrip(".")

        # Store query.
        self.queries.append(domain)

        # Parent domain.
        parent_domain = self.get_parent_domain(
            domain
        )

        # Store under parent domain.
        self.domain_history[
            parent_domain
        ].append(domain)

        # -------------------------------------------------
        # FIRST LABEL
        # -------------------------------------------------

        labels = domain.split(".")

        first_label = (
            labels[0]
            if labels
            else ""
        )

        # -------------------------------------------------
        # BASIC FEATURES
        # -------------------------------------------------

        query_length = len(domain)

        label_length = len(first_label)

        entropy = self.calculate_entropy(
            first_label
        )

        # -------------------------------------------------
        # INDICATOR 1
        # -------------------------------------------------

        long_query = (
            query_length
            >= self.length_threshold
        )

        # -------------------------------------------------
        # INDICATOR 2
        # -------------------------------------------------

        high_entropy = (
            entropy
            >= self.entropy_threshold
        )

        # -------------------------------------------------
        # UNIQUE SUBDOMAINS
        # -------------------------------------------------

        history = self.domain_history[
            parent_domain
        ]

        unique_queries = set(
            history
        )

        unique_subdomains = set()

        for query in history:

            query_parts = query.split(".")

            if len(query_parts) > 2:

                subdomain = ".".join(
                    query_parts[:-2]
                )

                unique_subdomains.add(
                    subdomain
                )

        # -------------------------------------------------
        # INDICATOR 3
        # -------------------------------------------------

        many_unique_subdomains = (
            len(unique_subdomains)
            >= self.unique_threshold
        )

        # -------------------------------------------------
        # INDICATOR 4
        # -------------------------------------------------

        query_frequency = len(history)

        high_query_frequency = (
            query_frequency
            >= self.frequency_threshold
        )

        # -------------------------------------------------
        # INDICATOR 5
        # -------------------------------------------------

        repeated_parent_domain = (
            query_frequency >= 5
            and len(unique_queries) >= 5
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

        if high_query_frequency:
            indicators += 1

        if repeated_parent_domain:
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
            "parent_domain": parent_domain,
            "status": status,
            "suspicious": suspicious,
            "score": indicators,
            "query_length": query_length,
            "label_length": label_length,
            "entropy": round(
                entropy,
                4
            ),
            "unique_subdomains": len(
                unique_subdomains
            ),
            "query_frequency": query_frequency,
            "indicators": {
                "long_query": long_query,
                "high_entropy": high_entropy,
                "many_unique_subdomains": (
                    many_unique_subdomains
                ),
                "high_query_frequency": (
                    high_query_frequency
                ),
                "repeated_parent_domain": (
                    repeated_parent_domain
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
    # TEST 1 - NORMAL DOMAIN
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
    # TEST 2 - SINGLE LONG DOMAIN
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 2 - SINGLE SUSPICIOUS-LOOKING QUERY")
    print("-" * 60)

    result = detector.analyze_query(
        "x8fj29dk39fj20dk39fj20dk39fj20dk.example.com"
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 3 - DNS TUNNEL-LIKE TRAFFIC
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 3 - MULTIPLE UNIQUE SUBDOMAINS")
    print("-" * 60)

    tunnel_queries = [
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
    ]

    for query in tunnel_queries:

        result = detector.analyze_query(
            query
        )

    print()
    print("Final Tunnel Analysis:")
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
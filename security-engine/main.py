"""
DNS Security Gateway
Security Engine

Performs:
1. Domain normalization
2. Blocklist checking
3. Domain validation
4. DGA detection using ML
5. DNS tunneling detection
"""

from pathlib import Path
import sys


# =========================================================
# PROJECT PATH
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SECURITY_ENGINE_PATH = Path(__file__).resolve().parent

if str(SECURITY_ENGINE_PATH) not in sys.path:
    sys.path.insert(0, str(SECURITY_ENGINE_PATH))

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# =========================================================
# IMPORTS
# =========================================================

from blocklist.engine import BlocklistEngine
from ml.model import DomainScoreModel
from tunnel.detector import TunnelDetector


# =========================================================
# SECURITY ENGINE
# =========================================================

class SecurityEngine:
    """Performs security checks on DNS domains."""

    DGA_THRESHOLD = 0.90

    def __init__(self, blocklist=None):
        """Initialize the Security Engine."""

        self.blocklist = (
            blocklist or BlocklistEngine()
        )

        self.ml_model = DomainScoreModel()

        self.tunnel_detector = TunnelDetector()

        print(
            "[SECURITY] Security Engine initialized."
        )

    # =====================================================
    # DOMAIN NORMALIZATION
    # =====================================================

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if domain is None:
            return ""

        domain = str(
            domain
        ).strip().lower()

        domain = domain.rstrip(".")

        return domain

    # =====================================================
    # DOMAIN VALIDATION
    # =====================================================

    def is_valid_domain_format(self, domain):
        """Perform basic domain-format validation."""

        if not domain:
            return False

        parts = domain.split(".")

        if len(parts) < 2:
            return False

        for part in parts:

            if not part:
                return False

            if len(part) > 63:
                return False

            for character in part:

                if not (
                    character.isalnum()
                    or character == "-"
                ):
                    return False

            if (
                part.startswith("-")
                or part.endswith("-")
            ):
                return False

        return True

    # =====================================================
    # SECURITY CHECK
    # =====================================================

    def check_domain(self, domain):
        """
        Perform all security checks.

        Checks:

        1. Blocklist
        2. Domain validation
        3. DGA ML detection
        4. DNS tunnel detection
        """

        # -------------------------------------------------
        # NORMALIZE
        # -------------------------------------------------

        domain = self.normalize_domain(
            domain
        )

        # -------------------------------------------------
        # EMPTY DOMAIN
        # -------------------------------------------------

        if not domain:

            result = {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Empty domain",
            }

            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| {result['reason']}"
            )

            return result

        # -------------------------------------------------
        # BLOCKLIST
        # -------------------------------------------------

        if self.blocklist.is_blocked(
            domain
        ):

            result = {
                "domain": domain,
                "status": "BLOCK",
                "reason": (
                    "Domain found in local "
                    "blocklist"
                ),
            }

            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| {result['reason']}"
            )

            return result

        # -------------------------------------------------
        # DOMAIN VALIDATION
        # -------------------------------------------------

        if not self.is_valid_domain_format(
            domain
        ):

            result = {
                "domain": domain,
                "status": "BLOCK",
                "reason": (
                    "Invalid domain format"
                ),
            }

            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| {result['reason']}"
            )

            return result

        # -------------------------------------------------
        # DGA ML CHECK
        # -------------------------------------------------

        ml_result = self.ml_model.predict(
            domain
        )

        prediction = ml_result.get(
            "prediction",
            "UNKNOWN"
        )

        probability = ml_result.get(
            "probability"
        )

        if (
            prediction == "DGA"
            and probability is not None
            and probability >= self.DGA_THRESHOLD
        ):

            result = {
                "domain": domain,
                "status": "BLOCK",
                "reason": (
                    "ML detected probable DGA "
                    f"domain "
                    f"(confidence: "
                    f"{probability * 100:.2f}%)"
                ),
                "ml_prediction": prediction,
                "ml_probability": probability,
            }

            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| {result['reason']}"
            )

            return result

        # -------------------------------------------------
        # DNS TUNNEL CHECK
        # -------------------------------------------------

        tunnel_result = (
            self.tunnel_detector.analyze_query(
                domain
            )
        )

        if tunnel_result["suspicious"]:

            result = {
                "domain": domain,
                "status": "BLOCK",
                "reason": (
                    "Possible DNS tunneling "
                    "activity detected"
                ),
                "ml_prediction": prediction,
                "ml_probability": probability,
                "tunnel_score": (
                    tunnel_result["score"]
                ),
                "tunnel_indicators": (
                    tunnel_result["indicators"]
                ),
            }

            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| {result['reason']}"
            )

            return result

        # -------------------------------------------------
        # ALLOW
        # -------------------------------------------------

        result = {
            "domain": domain,
            "status": "ALLOW",
            "reason": (
                "No security rule matched"
            ),
            "ml_prediction": prediction,
            "ml_probability": probability,
            "tunnel_score": (
                tunnel_result["score"]
            ),
            "tunnel_indicators": (
                tunnel_result["indicators"]
            ),
        }

        print(
            f"[SECURITY] ALLOWED: {domain} "
            f"| {result['reason']}"
        )

        return result


# =========================================================
# TEST
# =========================================================

def test_security_engine():
    """Test all Security Engine checks."""

    print("=" * 60)
    print(
        "DNS SECURITY GATEWAY - "
        "SECURITY ENGINE TEST"
    )
    print("=" * 60)

    engine = SecurityEngine()

    print()

    print(
        f"Loaded blocked hosts: "
        f"{len(engine.blocklist.blocked_domains)}"
    )

    # -----------------------------------------------------
    # TEST 1 - SAFE DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 1 - SAFE DOMAIN")
    print("=" * 60)

    result = engine.check_domain(
        "google.com"
    )

    print()
    print("Security Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 2 - DGA DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 2 - DGA DOMAIN")
    print("=" * 60)

    result = engine.check_domain(
        "cvyh1po636avyrsxebwbkn7.ddns.net"
    )

    print()
    print("Security Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 3 - TUNNEL PATTERN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - DNS TUNNEL PATTERN")
    print("=" * 60)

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

        result = engine.check_domain(
            query
        )

    print()
    print("Final Tunnel Security Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 4 - INVALID DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 4 - INVALID DOMAIN")
    print("=" * 60)

    result = engine.check_domain(
        "invalid_domain"
    )

    print()
    print("Security Result:")
    print(result)

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print(
        "SECURITY ENGINE TEST COMPLETE"
    )
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_security_engine()
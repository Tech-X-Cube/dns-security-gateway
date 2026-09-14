"""
DNS Security Gateway
Security Engine

Performs:
1. Domain normalization
2. Blocklist checking
3. Domain validation
4. DGA detection using ML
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


# =========================================================
# SECURITY ENGINE
# =========================================================

class SecurityEngine:
    """Performs security checks on DNS domains."""

    # ML threshold for DGA blocking.
    # 0.90 means the model must be at least 90%
    # confident that the domain is DGA.
    DGA_THRESHOLD = 0.90

    def __init__(self, blocklist=None):
        """Initialize the Security Engine."""

        self.blocklist = (
            blocklist or BlocklistEngine()
        )

        self.ml_model = DomainScoreModel()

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
        """
        Perform basic domain-format validation.

        This is not a complete DNS validator.
        """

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
        Check a domain against all current
        security rules.

        Order:

        1. Normalize
        2. Empty-domain check
        3. Blocklist
        4. Domain validation
        5. DGA ML detection
        6. Allow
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
        # BLOCKLIST CHECK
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
        # DOMAIN FORMAT CHECK
        # -------------------------------------------------

        if not self.is_valid_domain_format(
            domain
        ):

            result = {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Invalid domain format",
            }

            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| {result['reason']}"
            )

            return result

        # -------------------------------------------------
        # ML DGA CHECK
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

        # -------------------------------------------------
        # BLOCK HIGH-CONFIDENCE DGA
        # -------------------------------------------------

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
    """Test the Security Engine."""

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
    # TEST 2 - REAL DGA DOMAIN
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
    # TEST 3 - INVALID DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - INVALID DOMAIN")
    print("=" * 60)

    result = engine.check_domain(
        "invalid_domain"
    )

    print()
    print("Security Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 4 - NORMALIZATION
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 4 - DOMAIN NORMALIZATION")
    print("=" * 60)

    result = engine.check_domain(
        "Google.COM."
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
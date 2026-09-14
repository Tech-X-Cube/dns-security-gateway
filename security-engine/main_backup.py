"""
DNS Security Gateway
Security Engine

Performs security checks on requested domains
and sends the result to the Policy Engine.
"""

import sys
from pathlib import Path


# =========================================================
# PROJECT PATH
# =========================================================

SECURITY_ENGINE_PATH = Path(__file__).resolve().parent

if str(SECURITY_ENGINE_PATH) not in sys.path:
    sys.path.insert(0, str(SECURITY_ENGINE_PATH))


# =========================================================
# IMPORT ENGINES
# =========================================================

from blocklist.engine import BlocklistEngine
from policy_engine import PolicyEngine


# =========================================================
# SECURITY ENGINE
# =========================================================

class SecurityEngine:
    """Performs security checks on DNS domains."""

    def __init__(self, blocklist=None, policy_engine=None):
        """Initialize the Security Engine."""

        self.blocklist = blocklist or BlocklistEngine()
        self.policy_engine = policy_engine or PolicyEngine()

        print("[SECURITY] Security Engine initialized.")

    # -----------------------------------------------------
    # DOMAIN NORMALIZATION
    # -----------------------------------------------------

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if domain is None:
            return ""

        domain = str(domain).strip().lower()

        # Remove trailing DNS dot.
        domain = domain.rstrip(".")

        return domain

    # -----------------------------------------------------
    # DOMAIN VALIDATION
    # -----------------------------------------------------

    def is_valid_domain_format(self, domain):
        """
        Perform basic domain-format validation.

        This is only a basic validation check.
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

            if part.startswith("-") or part.endswith("-"):
                return False

        return True

    # -----------------------------------------------------
    # SECURITY CHECK
    # -----------------------------------------------------

    def check_domain(self, domain):
        """
        Perform security checks.

        Returns a security result.
        """

        domain = self.normalize_domain(domain)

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

        if self.blocklist.is_blocked(domain):

            result = {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Domain found in local blocklist",
            }

            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| {result['reason']}"
            )

            return result

        # -------------------------------------------------
        # DOMAIN FORMAT CHECK
        # -------------------------------------------------

        if not self.is_valid_domain_format(domain):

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
        # ALLOW
        # -------------------------------------------------

        result = {
            "domain": domain,
            "status": "ALLOW",
            "reason": "No basic security rule matched",
        }

        print(
            f"[SECURITY] ALLOWED: {domain} "
            f"| {result['reason']}"
        )

        return result

    # -----------------------------------------------------
    # SECURITY + POLICY
    # -----------------------------------------------------

    def evaluate_domain(self, domain):
        """
        Perform security checks and then send the result
        to the Policy Engine.

        Returns:
            dict: Final policy decision.
        """

        print()
        print(
            f"[SECURITY] Evaluating domain: {domain}"
        )

        # First perform security checks.
        security_result = self.check_domain(domain)

        # Then send result to Policy Engine.
        policy_decision = self.policy_engine.make_decision(
            security_result
        )

        return policy_decision


# =========================================================
# TEST
# =========================================================

def test_security_engine():
    """Test Security Engine + Policy Engine."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY")
    print("SECURITY ENGINE + POLICY ENGINE TEST")
    print("=" * 60)

    # -----------------------------------------------------
    # INITIALIZE
    # -----------------------------------------------------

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

    domain = "example.com"

    print(f"Domain: {domain}")

    decision = engine.evaluate_domain(domain)

    print()
    print("FINAL POLICY DECISION:")
    print(f"Domain : {decision['domain']}")
    print(f"Action : {decision['action']}")
    print(f"Reason : {decision['reason']}")

    # -----------------------------------------------------
    # TEST 2 - BLOCKED DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 2 - BLOCKED DOMAIN")
    print("=" * 60)

    blocked_domain = next(
        iter(engine.blocklist.blocked_domains),
        None
    )

    if blocked_domain:

        print(f"Domain: {blocked_domain}")

        decision = engine.evaluate_domain(
            blocked_domain
        )

        print()
        print("FINAL POLICY DECISION:")
        print(f"Domain : {decision['domain']}")
        print(f"Action : {decision['action']}")
        print(f"Reason : {decision['reason']}")

    else:

        print("[TEST] Blocklist is empty.")

    # -----------------------------------------------------
    # TEST 3 - INVALID DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - INVALID DOMAIN")
    print("=" * 60)

    domain = "invalid_domain"

    print(f"Domain: {domain}")

    decision = engine.evaluate_domain(domain)

    print()
    print("FINAL POLICY DECISION:")
    print(f"Domain : {decision['domain']}")
    print(f"Action : {decision['action']}")
    print(f"Reason : {decision['reason']}")

    # -----------------------------------------------------
    # TEST 4 - NORMALIZATION
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 4 - DOMAIN NORMALIZATION")
    print("=" * 60)

    domain = "Example.COM."

    print(f"Original domain: {domain}")

    decision = engine.evaluate_domain(domain)

    print()
    print("FINAL POLICY DECISION:")
    print(f"Domain : {decision['domain']}")
    print(f"Action : {decision['action']}")
    print(f"Reason : {decision['reason']}")

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("SECURITY + POLICY TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_security_engine()
"""
DNS Security Gateway
Gateway Controller

Connects the Security Engine, Policy Engine,
and Gateway Logger into one request-processing flow.
"""

import sys
from pathlib import Path


# =========================================================
# PROJECT PATH
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SECURITY_ENGINE_PATH = PROJECT_ROOT / "security-engine"
LOGGING_PATH = PROJECT_ROOT / "logging"

if str(SECURITY_ENGINE_PATH) not in sys.path:
    sys.path.insert(0, str(SECURITY_ENGINE_PATH))

if str(LOGGING_PATH) not in sys.path:
    sys.path.insert(0, str(LOGGING_PATH))


# =========================================================
# IMPORT COMPONENTS
# =========================================================

from main import SecurityEngine
from policy_engine import PolicyEngine
from gateway_logging.logger import GatewayLogger


# =========================================================
# GATEWAY CONTROLLER
# =========================================================

class GatewayController:
    """Coordinates the DNS security decision process."""

    def __init__(self):
        """Initialize all gateway components."""

        print("[GATEWAY] Initializing Gateway Controller...")

        self.security_engine = SecurityEngine()
        self.policy_engine = PolicyEngine()
        self.logger = GatewayLogger()

        print("[GATEWAY] Gateway Controller initialized.")

    # -----------------------------------------------------
    # PROCESS DNS REQUEST
    # -----------------------------------------------------

    def process_request(self, domain):
        """
        Process one DNS request.

        Flow:

            Domain
              ↓
            Security Engine
              ↓
            Policy Engine
              ↓
            Logger
              ↓
            Final Decision
        """

        print()
        print("=" * 60)
        print(f"[GATEWAY] Processing request: {domain}")
        print("=" * 60)

        # -------------------------------------------------
        # SECURITY ENGINE
        # -------------------------------------------------

        security_result = self.security_engine.check_domain(
            domain
        )

        # -------------------------------------------------
        # POLICY ENGINE
        # -------------------------------------------------

        policy_result = self.policy_engine.make_decision(
            security_result
        )

        # -------------------------------------------------
        # LOGGER
        # -------------------------------------------------

        self.logger.log_request(
            domain=security_result.get("domain", ""),
            security_status=security_result.get(
                "status",
                "BLOCK"
            ),
            action=policy_result.get(
                "action",
                "BLOCK"
            ),
            reason=policy_result.get(
                "reason",
                "No reason provided"
            )
        )

        # -------------------------------------------------
        # FINAL RESULT
        # -------------------------------------------------

        print()
        print("[GATEWAY] FINAL DECISION")
        print(f"Domain : {policy_result.get('domain', '')}")
        print(f"Action : {policy_result.get('action', 'BLOCK')}")
        print(f"Reason : {policy_result.get('reason', '')}")

        return policy_result


# =========================================================
# TEST
# =========================================================

def test_gateway_controller():
    """Test the complete gateway flow."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - CONTROLLER TEST")
    print("=" * 60)

    # -----------------------------------------------------
    # INITIALIZE
    # -----------------------------------------------------

    gateway = GatewayController()

    # -----------------------------------------------------
    # TEST 1 - SAFE DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 1 - SAFE DOMAIN")
    print("=" * 60)

    result = gateway.process_request(
        "example.com"
    )

    print()
    print("Returned Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 2 - BLOCKED DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 2 - BLOCKED DOMAIN")
    print("=" * 60)

    blocked_domain = next(
        iter(
            gateway.security_engine.blocklist.blocked_domains
        ),
        None
    )

    if blocked_domain:

        result = gateway.process_request(
            blocked_domain
        )

        print()
        print("Returned Result:")
        print(result)

    else:

        print("[TEST] Blocklist is empty.")

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("GATEWAY CONTROLLER TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_gateway_controller()
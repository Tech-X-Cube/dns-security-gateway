"""
DNS Security Gateway
Policy Engine

The Policy Engine makes the final ALLOW or BLOCK
decision based on security check results.
"""


class PolicyEngine:
    """Makes the final security decision for a DNS request."""

    def __init__(self):
        """Initialize the Policy Engine."""

        print("[POLICY] Policy Engine initialized.")

    def make_decision(self, security_result):
        """
        Make a final ALLOW or BLOCK decision.

        Args:
            security_result (dict):
                Result produced by the Security Engine.

        Returns:
            dict:
                Final policy decision.
        """

        # -------------------------------------------------
        # VALIDATE INPUT
        # -------------------------------------------------

        if not isinstance(security_result, dict):

            return {
                "domain": "",
                "action": "BLOCK",
                "reason": "Invalid security result",
            }

        # -------------------------------------------------
        # GET SECURITY RESULT
        # -------------------------------------------------

        domain = str(
            security_result.get("domain", "")
        ).strip().lower()

        status = str(
            security_result.get("status", "BLOCK")
        ).upper()

        reason = str(
            security_result.get(
                "reason",
                "No reason provided"
            )
        )

        # -------------------------------------------------
        # BLOCK
        # -------------------------------------------------

        if status == "BLOCK":

            decision = {
                "domain": domain,
                "action": "BLOCK",
                "reason": reason,
            }

            print(
                f"[POLICY] BLOCK: {domain} | {reason}"
            )

            return decision

        # -------------------------------------------------
        # ALLOW
        # -------------------------------------------------

        if status == "ALLOW":

            decision = {
                "domain": domain,
                "action": "ALLOW",
                "reason": reason,
            }

            print(
                f"[POLICY] ALLOW: {domain} | {reason}"
            )

            return decision

        # -------------------------------------------------
        # UNKNOWN STATUS
        # -------------------------------------------------

        decision = {
            "domain": domain,
            "action": "BLOCK",
            "reason": "Unknown security status",
        }

        print(
            f"[POLICY] BLOCK: {domain} | "
            f"Unknown security status"
        )

        return decision


# =========================================================
# TEST
# =========================================================

def test_policy_engine():
    """Test the Policy Engine."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - POLICY ENGINE TEST")
    print("=" * 60)

    policy_engine = PolicyEngine()

    # -----------------------------------------------------
    # TEST 1 - SAFE DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 1 - SAFE DOMAIN")
    print("=" * 60)

    safe_result = {
        "domain": "example.com",
        "status": "ALLOW",
        "reason": "No basic security rule matched",
    }

    decision = policy_engine.make_decision(
        safe_result
    )

    print()
    print("Policy Decision:")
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

    blocked_result = {
        "domain": "malicious.example",
        "status": "BLOCK",
        "reason": "Domain found in local blocklist",
    }

    decision = policy_engine.make_decision(
        blocked_result
    )

    print()
    print("Policy Decision:")
    print(f"Domain : {decision['domain']}")
    print(f"Action : {decision['action']}")
    print(f"Reason : {decision['reason']}")

    # -----------------------------------------------------
    # TEST 3 - UNKNOWN STATUS
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - UNKNOWN SECURITY STATUS")
    print("=" * 60)

    unknown_result = {
        "domain": "unknown.example",
        "status": "UNKNOWN",
        "reason": "Test unknown status",
    }

    decision = policy_engine.make_decision(
        unknown_result
    )

    print()
    print("Policy Decision:")
    print(f"Domain : {decision['domain']}")
    print(f"Action : {decision['action']}")
    print(f"Reason : {decision['reason']}")

    # -----------------------------------------------------
    # TEST 4 - INVALID INPUT
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 4 - INVALID INPUT")
    print("=" * 60)

    decision = policy_engine.make_decision(None)

    print()
    print("Policy Decision:")
    print(f"Domain : {decision['domain']}")
    print(f"Action : {decision['action']}")
    print(f"Reason : {decision['reason']}")

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("POLICY ENGINE TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_policy_engine()
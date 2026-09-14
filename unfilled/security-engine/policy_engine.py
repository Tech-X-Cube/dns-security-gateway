"""
Policy Engine (unfilled)
"""


class PolicyEngine:
    """Makes the final ALLOW or BLOCK decision."""

    def __init__(self):
        pass

    def make_decision(self, security_result):
        """
        Return a dict with action and reason.

        action should be ALLOW or BLOCK.
        """
        # TODO: BLOCK if security_result is invalid
        # TODO: copy ALLOW or BLOCK from security_result["status"]
        raise NotImplementedError

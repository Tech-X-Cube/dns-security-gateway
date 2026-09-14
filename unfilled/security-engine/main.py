"""
Security Engine (unfilled)
"""


class SecurityEngine:
    """Performs security checks on DNS domains."""

    def __init__(self, blocklist=None):
        # TODO: store or create the blocklist engine
        pass

    def normalize_domain(self, domain):
        """Normalize a domain name."""
        # TODO: strip, lowercase, remove trailing dot
        raise NotImplementedError

    def check_domain(self, domain):
        """
        Return a dict with domain, status, and reason.

        status should be ALLOW or BLOCK.
        """
        # TODO: reject empty or invalid domains
        # TODO: BLOCK if the domain is on the blocklist
        # TODO: otherwise ALLOW
        raise NotImplementedError

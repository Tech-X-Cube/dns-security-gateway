"""
DNS Request Handler (unfilled)
"""


class DNSRequestHandler:
    """Handles DNS requests and applies blocklist protection."""

    def __init__(self, blocklist=None):
        # TODO: store or create the blocklist engine
        pass

    def normalize_domain(self, domain):
        """Normalize a DNS domain."""
        # TODO: strip, lowercase, remove trailing dot
        raise NotImplementedError

    def resolve_domain(self, domain):
        """
        Check the domain against the blocklist.

        BLOCKED: do not resolve.
        ALLOWED: resolve IPv4 addresses.
        """
        # TODO: normalize domain
        # TODO: return [] if blocked
        # TODO: resolve with socket.getaddrinfo for allowed domains
        raise NotImplementedError

    def check_domain(self, domain):
        """Return True if the domain is blocked."""
        # TODO: use the blocklist engine
        raise NotImplementedError

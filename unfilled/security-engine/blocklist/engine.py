"""
Blocklist Engine (unfilled)
"""


class BlocklistEngine:
    """Manages the local DNS security blocklist."""

    def __init__(self, blocklist_file=None):
        # TODO: default path = backend/data/processed/blocked_domains.txt
        # TODO: load the file into a set
        pass

    def normalize_domain(self, domain):
        """Normalize a domain name."""
        # TODO: strip, lowercase, remove trailing dot
        raise NotImplementedError

    def load_blocklist(self):
        """Load blocked domains from the processed blocklist file."""
        # TODO: read each line into self.blocked_domains
        raise NotImplementedError

    def is_blocked(self, domain):
        """Return True if the domain exists in the blocklist."""
        # TODO: normalize then check the set
        raise NotImplementedError

    def add_domain(self, domain):
        """Add a domain to the in-memory blocklist."""
        # TODO: normalize and add
        raise NotImplementedError

    def remove_domain(self, domain):
        """Remove a domain from the in-memory blocklist."""
        # TODO: normalize and discard
        raise NotImplementedError

    def count(self):
        """Return the number of blocked hosts."""
        # TODO: return len(self.blocked_domains)
        raise NotImplementedError

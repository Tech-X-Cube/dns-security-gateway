"""
DNS Cache (unfilled)
"""


class DNSCache:
    """Simple in-memory DNS cache."""

    def __init__(self, ttl=60):
        # TODO: store ttl and an empty cache dict
        pass

    def get(self, domain):
        """Return cached addresses, or None on miss/expiry."""
        # TODO: look up domain
        # TODO: delete and return None if expired
        raise NotImplementedError

    def set(self, domain, addresses):
        """Store DNS results in the cache."""
        # TODO: save addresses and created_at timestamp
        raise NotImplementedError

    def clear(self):
        """Clear the entire DNS cache."""
        # TODO: empty the cache
        raise NotImplementedError

    def size(self):
        """Return the number of cached domains."""
        # TODO: return len(cache)
        raise NotImplementedError

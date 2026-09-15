"""
DNS Security Gateway
DNS Cache

Stores recent DNS responses so repeated requests
can be answered faster without performing another
DNS lookup.
"""

import time


class DNSCache:
    """Simple in-memory DNS cache."""

    def __init__(self, ttl=300):
        """
        Initialize the DNS cache.

        Args:
            ttl: Cache lifetime in seconds.
                 Default is 300 seconds (5 minutes).
        """

        self.ttl = ttl
        self.cache = {}

        print(
            f"[CACHE] DNS Cache initialized "
            f"(TTL: {self.ttl} seconds)."
        )

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if domain is None:
            return ""

        return str(domain).strip().lower().rstrip(".")

    def get(self, domain):
        """
        Get a domain from the cache.

        Returns:
            list[str] if a valid cached entry exists.
            None if the domain is not cached or expired.
        """

        domain = self.normalize_domain(domain)

        if not domain:
            return None

        if domain not in self.cache:
            print(f"[CACHE] MISS: {domain}")
            return None

        entry = self.cache[domain]

        current_time = time.time()

        age = current_time - entry["timestamp"]

        # Check whether the cached entry expired.
        if age >= self.ttl:

            print(f"[CACHE] EXPIRED: {domain}")

            del self.cache[domain]

            return None

        print(f"[CACHE] HIT: {domain}")

        return entry["addresses"]

    def set(self, domain, addresses):
        """
        Store DNS addresses in the cache.
        """

        domain = self.normalize_domain(domain)

        if not domain:
            return

        if not addresses:
            return

        self.cache[domain] = {
            "addresses": list(addresses),
            "timestamp": time.time(),
        }

        print(
            f"[CACHE] STORED: {domain} "
            f"-> {addresses}"
        )

    def remove(self, domain):
        """Remove a domain from the cache."""

        domain = self.normalize_domain(domain)

        if domain in self.cache:

            del self.cache[domain]

            print(
                f"[CACHE] REMOVED: {domain}"
            )

    def clear(self):
        """Clear the entire DNS cache."""

        self.cache.clear()

        print("[CACHE] Cache cleared.")

    def size(self):
        """Return the number of cached domains."""

        return len(self.cache)


# =========================================================
# TEST
# =========================================================

def test_dns_cache():
    """Test the DNS cache."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - DNS CACHE TEST")
    print("=" * 60)

    cache = DNSCache(ttl=300)

    domain = "example.com"

    addresses = [
        "93.184.216.34"
    ]

    # -----------------------------------------------------
    # TEST 1 - CACHE MISS
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 1 - CACHE MISS")
    print("=" * 60)

    result = cache.get(domain)

    print(f"Result: {result}")

    # -----------------------------------------------------
    # TEST 2 - STORE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 2 - STORE DNS RESPONSE")
    print("=" * 60)

    cache.set(
        domain,
        addresses
    )

    print(
        f"Cache size: {cache.size()}"
    )

    # -----------------------------------------------------
    # TEST 3 - CACHE HIT
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - CACHE HIT")
    print("=" * 60)

    result = cache.get(
        "Example.COM."
    )

    print(
        f"Cached result: {result}"
    )

    # -----------------------------------------------------
    # TEST 4 - REMOVE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 4 - REMOVE ENTRY")
    print("=" * 60)

    cache.remove(domain)

    print(
        f"Cache size: {cache.size()}"
    )

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("DNS CACHE TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_dns_cache()
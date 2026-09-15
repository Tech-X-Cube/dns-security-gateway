"""
DNS Security Gateway
DNS Request Handler

Checks DNS requests against the security blocklist,
uses the DNS cache, and resolves allowed domains.
"""

import socket
import sys
from pathlib import Path


# =========================================================
# PROJECT PATH
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SECURITY_ENGINE_PATH = PROJECT_ROOT / "security-engine"

if str(SECURITY_ENGINE_PATH) not in sys.path:
    sys.path.insert(0, str(SECURITY_ENGINE_PATH))


# =========================================================
# IMPORTS
# =========================================================

from blocklist.engine import BlocklistEngine

from dns.cache import DNSCache


# =========================================================
# DNS REQUEST HANDLER
# =========================================================

class DNSRequestHandler:
    """Handles DNS requests with security and caching."""

    def __init__(self):
        """Initialize DNS handler."""

        self.blocklist = BlocklistEngine()

        self.cache = DNSCache(
            ttl=300
        )

        print("[DNS] DNS Request Handler initialized.")

    # -----------------------------------------------------
    # NORMALIZE DOMAIN
    # -----------------------------------------------------

    def normalize_domain(self, domain):
        """Normalize a DNS domain."""

        if domain is None:
            return ""

        return str(domain).strip().lower().rstrip(".")

    # -----------------------------------------------------
    # RESOLVE DOMAIN
    # -----------------------------------------------------

    def resolve_domain(self, domain):
        """
        Check security, then use cache or DNS resolution.

        Returns:
            list[str]: IPv4 addresses.
        """

        domain = self.normalize_domain(domain)

        if not domain:
            print("[DNS] Error: Empty domain.")
            return []

        # -------------------------------------------------
        # BLOCKLIST CHECK
        # -------------------------------------------------

        if self.blocklist.is_blocked(domain):

            print(
                f"[DNS] BLOCKED REQUEST: {domain}"
            )

            return []

        # -------------------------------------------------
        # CACHE CHECK
        # -------------------------------------------------

        cached_addresses = self.cache.get(
            domain
        )

        if cached_addresses is not None:

            print(
                f"[DNS] Returning cached response: "
                f"{domain}"
            )

            return cached_addresses

        # -------------------------------------------------
        # DNS RESOLUTION
        # -------------------------------------------------

        print(
            f"[DNS] CACHE MISS - Resolving: {domain}"
        )

        try:

            results = socket.getaddrinfo(
                domain,
                None,
                socket.AF_INET
            )

            addresses = []

            for result in results:

                address = result[4][0]

                if address not in addresses:
                    addresses.append(address)

            # -------------------------------------------------
            # STORE SUCCESSFUL RESULT
            # -------------------------------------------------

            if addresses:

                self.cache.set(
                    domain,
                    addresses
                )

                print(
                    f"[DNS] Resolved {domain}: "
                    f"{addresses}"
                )

            else:

                print(
                    f"[DNS] No IPv4 address found: "
                    f"{domain}"
                )

            return addresses

        except socket.gaierror:

            print(
                f"[DNS] Could not resolve: "
                f"{domain}"
            )

            return []

        except Exception as error:

            print(
                f"[DNS] Unexpected DNS error: "
                f"{error}"
            )

            return []

    # -----------------------------------------------------
    # CHECK DOMAIN
    # -----------------------------------------------------

    def check_domain(self, domain):
        """Check whether a domain is blocked."""

        domain = self.normalize_domain(
            domain
        )

        if not domain:
            return False

        return self.blocklist.is_blocked(
            domain
        )


# =========================================================
# TEST
# =========================================================

def test_dns_handler():
    """Test DNS handler with cache."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - DNS HANDLER TEST")
    print("=" * 60)

    handler = DNSRequestHandler()

    # -----------------------------------------------------
    # TEST 1 - FIRST REQUEST
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 1 - FIRST REQUEST")
    print("=" * 60)

    domain = "example.com"

    print(
        f"Domain: {domain}"
    )

    addresses = handler.resolve_domain(
        domain
    )

    print()
    print(
        f"DNS Response: {addresses}"
    )

    # -----------------------------------------------------
    # TEST 2 - SECOND REQUEST
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 2 - SECOND REQUEST")
    print("=" * 60)

    print(
        f"Domain: {domain}"
    )

    addresses = handler.resolve_domain(
        domain
    )

    print()
    print(
        f"DNS Response: {addresses}"
    )

    # -----------------------------------------------------
    # TEST 3 - BLOCKED DOMAIN
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - BLOCKED DOMAIN")
    print("=" * 60)

    blocked_domain = next(
        iter(
            handler.blocklist.blocked_domains
        ),
        None
    )

    if blocked_domain:

        print(
            f"Domain: {blocked_domain}"
        )

        addresses = handler.resolve_domain(
            blocked_domain
        )

        print()
        print(
            f"DNS Response: {addresses}"
        )

    else:

        print(
            "[TEST] Blocklist is empty."
        )

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("DNS HANDLER + CACHE TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_dns_handler()
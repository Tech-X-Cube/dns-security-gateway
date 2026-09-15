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

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

if str(SECURITY_ENGINE_PATH) not in sys.path:
    sys.path.insert(0, str(SECURITY_ENGINE_PATH))


# =========================================================
# IMPORTS
# =========================================================

from blocklist.engine import BlocklistEngine

# Import local cache.py directly from the dns_gateway folder.
CACHE_PATH = PROJECT_ROOT / "dns_gateway" / "cache.py"

import importlib.util

cache_spec = importlib.util.spec_from_file_location(
    "dns_cache_module",
    CACHE_PATH
)

if cache_spec is None or cache_spec.loader is None:
    raise ImportError(
        f"Could not load DNS cache module: {CACHE_PATH}"
    )

cache_module = importlib.util.module_from_spec(cache_spec)

sys.modules["dns_cache_module"] = cache_module

cache_spec.loader.exec_module(cache_module)

DNSCache = cache_module.DNSCache


# =========================================================
# DNS REQUEST HANDLER
# =========================================================

class DNSRequestHandler:
    """Handles DNS requests with security and caching."""

    def __init__(self):
        """Initialize DNS handler."""

        self.blocklist = BlocklistEngine()

        self.cache = DNSCache()

        print("[DNS] DNS Request Handler initialized.")

    # =====================================================
    # DOMAIN NORMALIZATION
    # =====================================================

    def normalize_domain(self, domain):
        """
        Normalize a domain name.

        Removes:
        - spaces
        - trailing dot
        - URL prefixes
        """

        if not isinstance(domain, str):
            return ""

        domain = domain.strip().lower()

        if domain.startswith("http://"):
            domain = domain[7:]

        elif domain.startswith("https://"):
            domain = domain[8:]

        domain = domain.split("/")[0]

        domain = domain.rstrip(".")

        return domain

    # =====================================================
    # DNS RESOLUTION
    # =====================================================

    def resolve_domain(self, domain):
        """
        Resolve an allowed domain.

        Uses cache before performing DNS resolution.
        """

        domain = self.normalize_domain(domain)

        if not domain:
            print("[DNS] Invalid empty domain.")
            return []

        # -------------------------------------------------
        # SECURITY CHECK
        # -------------------------------------------------

        if self.blocklist.is_blocked(domain):

            print(
                f"[DNS] BLOCKED - Not resolving: {domain}"
            )

            return []

        # -------------------------------------------------
        # CACHE CHECK
        # -------------------------------------------------

        cached_result = self.cache.get(domain)

        if cached_result is not None:

            print(
                f"[DNS] CACHE HIT: {domain}"
            )

            return cached_result

        # -------------------------------------------------
        # DNS RESOLUTION
        # -------------------------------------------------

        print(
            f"[DNS] CACHE MISS - Resolving: {domain}"
        )

        try:

            addresses = socket.gethostbyname_ex(domain)[2]

            if addresses:

                self.cache.set(
                    domain,
                    addresses
                )

                print(
                    f"[DNS] Resolved {domain}: {addresses}"
                )

                return addresses

            print(
                f"[DNS] No addresses found: {domain}"
            )

            return []

        except socket.gaierror:

            print(
                f"[DNS] Could not resolve: {domain}"
            )

            return []

        except Exception as error:

            print(
                f"[DNS] Resolution error for "
                f"{domain}: {error}"
            )

            return []

    # =====================================================
    # COMPATIBILITY METHOD
    # =====================================================

    def resolve(self, domain):
        """
        Compatibility wrapper used by GatewayController.
        """

        return self.resolve_domain(domain)

    # =====================================================
    # DOMAIN CHECK
    # =====================================================

    def check_domain(self, domain):
        """
        Check whether a domain is blocked.

        Returns a simple security result.
        """

        normalized_domain = self.normalize_domain(domain)

        if not normalized_domain:

            return {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Invalid domain"
            }

        if self.blocklist.is_blocked(
            normalized_domain
        ):

            return {
                "domain": normalized_domain,
                "status": "BLOCK",
                "reason": "Domain is present in blocklist"
            }

        return {
            "domain": normalized_domain,
            "status": "ALLOW",
            "reason": "Domain is not in blocklist"
        }


# =========================================================
# TEST
# =========================================================

def test_dns_handler():

    print("=" * 60)
    print("DNS SECURITY GATEWAY - DNS HANDLER TEST")
    print("=" * 60)

    handler = DNSRequestHandler()

    # -----------------------------------------------------
    # TEST 1
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 1 - NORMALIZATION")
    print("-" * 60)

    domains = [
        "example.com",
        "EXAMPLE.COM",
        "https://example.com/",
        "example.com."
    ]

    for domain in domains:

        normalized = handler.normalize_domain(
            domain
        )

        print(
            f"{domain} -> {normalized}"
        )

    # -----------------------------------------------------
    # TEST 2
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 2 - DNS RESOLUTION")
    print("-" * 60)

    result = handler.resolve_domain(
        "example.com"
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # TEST 3
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 3 - CACHE")
    print("-" * 60)

    print("First request:")

    handler.resolve_domain(
        "example.com"
    )

    print()
    print("Second request:")

    handler.resolve_domain(
        "example.com"
    )

    # -----------------------------------------------------
    # TEST 4
    # -----------------------------------------------------

    print()
    print("-" * 60)
    print("TEST 4 - DOMAIN CHECK")
    print("-" * 60)

    result = handler.check_domain(
        "example.com"
    )

    print()
    print("Result:")
    print(result)

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("DNS HANDLER TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    test_dns_handler()
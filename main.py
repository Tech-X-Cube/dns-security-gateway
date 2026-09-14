"""
DNS Security Gateway
Main Application
"""

from datetime import datetime
import importlib.util
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent


def load_module(module_name, file_path):
    """Load a Python module directly from its file path."""

    spec = importlib.util.spec_from_file_location(
        module_name,
        file_path
    )

    if spec is None or spec.loader is None:
        raise ImportError(
            f"Could not load module: {file_path}"
        )

    module = importlib.util.module_from_spec(spec)

    spec.loader.exec_module(module)

    return module


# ============================================================
# LOAD DNS HANDLER
# ============================================================

dns_module = load_module(
    "dns_handler",
    PROJECT_ROOT / "dns" / "handler.py"
)

DNSRequestHandler = dns_module.DNSRequestHandler


# ============================================================
# LOAD DNS CACHE
# ============================================================

cache_module = load_module(
    "dns_cache",
    PROJECT_ROOT / "dns" / "cache.py"
)

DNSCache = cache_module.DNSCache


# ============================================================
# LOAD BLOCKLIST
# ============================================================

blocklist_module = load_module(
    "blocklist_engine",
    PROJECT_ROOT
    / "security-engine"
    / "blocklist"
    / "engine.py"
)

BlocklistEngine = blocklist_module.BlocklistEngine


# ============================================================
# LOAD SECURITY ENGINE
# ============================================================

security_module = load_module(
    "security_engine",
    PROJECT_ROOT
    / "security-engine"
    / "main.py"
)

SecurityEngine = security_module.SecurityEngine


# ============================================================
# LOAD POLICY ENGINE
# ============================================================

policy_module = load_module(
    "policy_engine",
    PROJECT_ROOT
    / "security-engine"
    / "policy_engine.py"
)

PolicyEngine = policy_module.PolicyEngine


# ============================================================
# LOAD GATEWAY LOGGER
# ============================================================

logger_module = load_module(
    "gateway_logger",
    PROJECT_ROOT / "logging" / "logger.py"
)

GatewayLogger = logger_module.GatewayLogger


# ============================================================
# PROCESS DNS REQUEST
# ============================================================

def process_dns_request(
    domain,
    dns_handler,
    dns_cache,
    security_engine,
    policy_engine,
    gateway_logger
):
    """Process a DNS request."""

    print()
    print("=" * 60)
    print("PROCESSING DNS REQUEST")
    print("=" * 60)

    print(f"Requested domain: {domain}")

    # --------------------------------------------------------
    # SECURITY CHECK
    # --------------------------------------------------------

    print("-" * 60)
    print("[1] SECURITY CHECK")

    security_result = security_engine.check_domain(
        domain
    )

    print(
        f"Security status : "
        f"{security_result['status']}"
    )

    print(
        f"Security reason : "
        f"{security_result['reason']}"
    )

    # --------------------------------------------------------
    # POLICY DECISION
    # --------------------------------------------------------

    print("-" * 60)
    print("[2] POLICY DECISION")

    policy_result = policy_engine.make_decision(
        security_result
    )

    print(
        f"Policy decision : "
        f"{policy_result['action']}"
    )

    print(
        f"Policy reason   : "
        f"{policy_result['reason']}"
    )

    # --------------------------------------------------------
    # BLOCK
    # --------------------------------------------------------

    if policy_result["action"] == "BLOCK":

        print("-" * 60)
        print("[3] FINAL RESULT")

        print("RESULT : BLOCK")
        print("DNS resolver was NOT contacted.")

        gateway_logger.log_request(
            domain=domain,
            security_status=security_result["status"],
            action=policy_result["action"],
            reason=policy_result["reason"],
        )

        return

    # --------------------------------------------------------
    # CACHE
    # --------------------------------------------------------

    print("-" * 60)
    print("[3] DNS CACHE")

    cached_addresses = dns_cache.get(domain)

    if cached_addresses is not None:

        print("CACHE : HIT")

        print("Cached IP addresses:")

        for address in cached_addresses:
            print(f"  {address}")

        gateway_logger.log_request(
            domain=domain,
            security_status=security_result["status"],
            action="ALLOW",
            reason="Served from DNS cache",
        )

        return

    print("CACHE : MISS")

    # --------------------------------------------------------
    # DNS RESOLUTION
    # --------------------------------------------------------

    print("-" * 60)
    print("[4] DNS RESOLVER")

    addresses = dns_handler.resolve_domain(
        domain
    )

    if not addresses:

        print("DNS resolution failed.")

        gateway_logger.log_request(
            domain=domain,
            security_status=security_result["status"],
            action="ALLOW",
            reason="DNS resolution failed",
        )

        return

    print("Resolved IP addresses:")

    for address in addresses:
        print(f"  {address}")

    # --------------------------------------------------------
    # SAVE TO CACHE
    # --------------------------------------------------------

    print("-" * 60)
    print("[5] SAVE TO CACHE")

    dns_cache.set(
        domain,
        addresses
    )

    print("DNS result stored in cache.")

    print("-" * 60)
    print("RESULT : ALLOW")

    gateway_logger.log_request(
        domain=domain,
        security_status=security_result["status"],
        action="ALLOW",
        reason=policy_result["reason"],
    )


# ============================================================
# START GATEWAY
# ============================================================

def start_gateway():
    """Start the DNS Security Gateway."""

    print()
    print("=" * 60)
    print("           DNS SECURITY GATEWAY")
    print("=" * 60)

    print(
        "Gateway started : "
        + datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )

    print("Status          : RUNNING")
    print("Mode            : DEVELOPMENT")

    print("-" * 60)

    # --------------------------------------------------------
    # INITIALIZE COMPONENTS
    # --------------------------------------------------------

    blocklist = BlocklistEngine()

    dns_handler = DNSRequestHandler(blocklist=blocklist)

    dns_cache = DNSCache(
        ttl=60
    )

    security_engine = SecurityEngine(blocklist=blocklist)

    policy_engine = PolicyEngine()

    gateway_logger = GatewayLogger()

    print()
    print("Components:")
    print("  DNS Handler     : READY")
    print("  DNS Cache       : READY")
    print("  Blocklist       : READY")
    print("  Security Engine : READY")
    print("  Policy Engine   : READY")
    print("  Gateway Logger  : READY")

    print("=" * 60)

    # --------------------------------------------------------
    # TEST 1
    # --------------------------------------------------------

    print()
    print("TEST 1 — SAFE DOMAIN")

    process_dns_request(
        domain="example.com",
        dns_handler=dns_handler,
        dns_cache=dns_cache,
        security_engine=security_engine,
        policy_engine=policy_engine,
        gateway_logger=gateway_logger
    )

    # --------------------------------------------------------
    # TEST 2
    # --------------------------------------------------------

    print()
    print("TEST 2 — CACHE TEST")

    process_dns_request(
        domain="example.com",
        dns_handler=dns_handler,
        dns_cache=dns_cache,
        security_engine=security_engine,
        policy_engine=policy_engine,
        gateway_logger=gateway_logger
    )

    # --------------------------------------------------------
    # TEST 3
    # --------------------------------------------------------

    print()
    print("TEST 3 — BLOCKED DOMAIN")

    sample_blocked = next(
        (
            domain
            for domain in blocklist.blocked_domains
            if any(character.isalpha() for character in domain)
        ),
        "malicious.example"
    )

    process_dns_request(
        domain=sample_blocked,
        dns_handler=dns_handler,
        dns_cache=dns_cache,
        security_engine=security_engine,
        policy_engine=policy_engine,
        gateway_logger=gateway_logger
    )

    print()
    print("=" * 60)
    print("GATEWAY TEST COMPLETED")
    print("=" * 60)


# ============================================================
# PROGRAM START
# ============================================================

if __name__ == "__main__":
    start_gateway()
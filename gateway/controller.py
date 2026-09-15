"""
DNS Security Gateway
Gateway Controller

Main flow:

DNS Request
    ↓
Security Engine
    ↓
Policy Engine
    ↓
Logger
    ↓
DNS Handler
    ↓
DNS Response
"""

from pathlib import Path
import sys
import importlib.util


# =========================================================
# PROJECT ROOT
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# =========================================================
# SECURITY ENGINE PATH
# =========================================================

SECURITY_ENGINE_PATH = PROJECT_ROOT / "security-engine"


# =========================================================
# MODULE LOADER
# =========================================================

def load_module(module_name, file_path):
    """Load a Python module from a file path."""

    spec = importlib.util.spec_from_file_location(
        module_name,
        file_path
    )

    if spec is None or spec.loader is None:
        raise ImportError(
            f"Could not load module: {file_path}"
        )

    module = importlib.util.module_from_spec(spec)

    sys.modules[module_name] = module

    spec.loader.exec_module(module)

    return module


# =========================================================
# LOAD SECURITY ENGINE
# =========================================================

security_main = load_module(
    "security_engine_main",
    SECURITY_ENGINE_PATH / "main.py"
)

SecurityEngine = security_main.SecurityEngine


# =========================================================
# LOAD POLICY ENGINE
# =========================================================

policy_module = load_module(
    "security_policy_engine",
    SECURITY_ENGINE_PATH / "policy_engine.py"
)

PolicyEngine = policy_module.PolicyEngine


# =========================================================
# PROJECT IMPORTS
# =========================================================

from gateway_logging.logger import GatewayLogger
from dns_gateway.handler import DNSRequestHandler


# =========================================================
# GATEWAY CONTROLLER
# =========================================================

class GatewayController:
    """Main controller for the DNS Security Gateway."""

    def __init__(self):

        print(
            "[GATEWAY] Initializing Gateway Controller..."
        )

        # -------------------------------------------------
        # SECURITY ENGINE
        # -------------------------------------------------

        self.security_engine = SecurityEngine()

        # -------------------------------------------------
        # POLICY ENGINE
        # -------------------------------------------------

        self.policy_engine = PolicyEngine()

        # -------------------------------------------------
        # LOGGER
        # -------------------------------------------------

        self.logger = GatewayLogger()

        # -------------------------------------------------
        # DNS HANDLER
        # -------------------------------------------------

        self.dns_handler = DNSRequestHandler()

        print(
            "[GATEWAY] Gateway Controller initialized."
        )

    # =====================================================
    # PROCESS DNS REQUEST
    # =====================================================

    def process_request(self, domain):
        """
        Process one DNS request through the complete
        security gateway pipeline.
        """

        print()
        print("=" * 60)

        print(
            f"[GATEWAY] Processing request: {domain}"
        )

        print("=" * 60)

        # =================================================
        # STEP 1 - SECURITY ENGINE
        # =================================================

        security_result = (
            self.security_engine.check_domain(
                domain
            )
        )

        # =================================================
        # STEP 2 - POLICY ENGINE
        # =================================================

        policy_result = (
            self.policy_engine.make_decision(
                security_result
            )
        )

        # =================================================
        # STEP 3 - LOGGING
        # =================================================

        self.logger.log_request(
            domain=policy_result["domain"],
            security_status=security_result.get(
                "status",
                "UNKNOWN"
            ),
            action=policy_result["action"],
            reason=policy_result["reason"]
        )

        # =================================================
        # STEP 4 - DNS RESOLUTION
        # =================================================

        if policy_result["action"] == "ALLOW":

            dns_response = (
                self.dns_handler.resolve_domain(
                    policy_result["domain"]
                )
            )

        else:

            dns_response = []

            print(
                "[GATEWAY] DNS request blocked."
            )

        # =================================================
        # STEP 5 - BUILD FINAL RESULT
        # =================================================

        final_result = {
            "domain": policy_result["domain"],

            "action": policy_result["action"],

            "reason": policy_result["reason"],

            "risk_score": security_result.get(
                "risk_score",
                0
            ),

            "security_status": security_result.get(
                "status",
                "UNKNOWN"
            ),

            "dga": security_result.get(
                "dga"
            ),

            "ml": security_result.get(
                "ml"
            ),

            "heuristics": security_result.get(
                "heuristics"
            ),

            "tunnel": security_result.get(
                "tunnel"
            ),

            "dns_response": dns_response
        }

        # =================================================
        # STEP 6 - DISPLAY FINAL DECISION
        # =================================================

        print()
        print("[GATEWAY] FINAL DECISION")

        print(
            f"Domain      : "
            f"{final_result['domain']}"
        )

        print(
            f"Action      : "
            f"{final_result['action']}"
        )

        print(
            f"Risk Score  : "
            f"{final_result['risk_score']}"
        )

        print(
            f"Reason      : "
            f"{final_result['reason']}"
        )

        # -------------------------------------------------
        # ML RESULT
        # -------------------------------------------------

        if final_result["ml"]:

            ml_result = final_result["ml"]

            print(
                f"ML Status   : "
                f"{ml_result.get('status', 'UNKNOWN')}"
            )

            print(
                f"ML Risk     : "
                f"{ml_result.get('risk', 'UNKNOWN')}"
            )

            print(
                f"ML Confidence: "
                f"{ml_result.get('confidence', 0)}%"
            )

            print(
                f"ML Suspicious: "
                f"{ml_result.get('suspicious_probability', 0)}%"
            )

        # -------------------------------------------------
        # DGA RESULT
        # -------------------------------------------------

        if final_result["dga"]:

            dga_result = final_result["dga"]

            print(
                f"DGA Risk    : "
                f"{dga_result.get('risk', 'UNKNOWN')}"
            )

            print(
                f"DGA Score   : "
                f"{dga_result.get('score', 0)}"
            )

        # -------------------------------------------------
        # TUNNEL RESULT
        # -------------------------------------------------

        if final_result["tunnel"]:

            tunnel_result = final_result["tunnel"]

            print(
                f"Tunnel      : "
                f"{tunnel_result.get('status', 'UNKNOWN')}"
            )

            print(
                f"Tunnel Score: "
                f"{tunnel_result.get('score', 0)}"
            )

        # -------------------------------------------------
        # DNS RESPONSE
        # -------------------------------------------------

        if policy_result["action"] == "ALLOW":

            print(
                f"DNS Response: "
                f"{dns_response}"
            )

        # -------------------------------------------------
        # RETURN
        # -------------------------------------------------

        return final_result


# =========================================================
# TEST
# =========================================================

def test_gateway_controller():

    print("=" * 60)

    print(
        "DNS SECURITY GATEWAY - "
        "CONTROLLER TEST"
    )

    print("=" * 60)

    gateway = GatewayController()

    # =====================================================
    # TEST 1 - SAFE DOMAIN
    # =====================================================

    print()
    print("=" * 60)
    print("TEST 1 - SAFE DOMAIN")
    print("=" * 60)

    result = gateway.process_request(
        "example.com"
    )

    print()
    print("Returned Result:")
    print(result)

    # =====================================================
    # TEST 2 - DGA / ML SUSPICIOUS DOMAIN
    # =====================================================

    print()
    print("=" * 60)
    print("TEST 2 - DGA + ML SUSPICIOUS DOMAIN")
    print("=" * 60)

    result = gateway.process_request(
        "cvyh1po636avyrsxebwbkn7.ddns.net"
    )

    print()
    print("Returned Result:")
    print(result)

    # =====================================================
    # TEST 3 - MULTIPLE DNS QUERIES
    # =====================================================

    print()
    print("=" * 60)
    print("TEST 3 - MULTIPLE DNS QUERIES")
    print("=" * 60)

    tunnel_queries = [

        "a8f39dk2.example.net",

        "k29fj30x.example.net",

        "p91kd82m.example.net",

        "x73md91q.example.net",

        "q82jf30k.example.net",

        "m19dk72p.example.net",

        "z82ks91d.example.net",

        "r72jf20x.example.net",

        "b39kd82m.example.net",

        "n20fj73q.example.net",

        "w82kd91p.example.net",

        "t73mx20k.example.net",

        "h39jf82d.example.net",

        "y20kd73m.example.net",

        "c91fj82q.example.net"
    ]

    result = None

    for domain in tunnel_queries:

        result = gateway.process_request(
            domain
        )

    print()
    print("Final Multiple-Query Result:")
    print(result)

    # =====================================================
    # TEST 4 - INVALID DOMAIN
    # =====================================================

    print()
    print("=" * 60)
    print("TEST 4 - INVALID DOMAIN")
    print("=" * 60)

    result = gateway.process_request(
        "invalid_domain"
    )

    print()
    print("Returned Result:")
    print(result)

    # =====================================================
    # COMPLETE
    # =====================================================

    print()
    print("=" * 60)

    print(
        "GATEWAY CONTROLLER TEST COMPLETE"
    )

    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    test_gateway_controller()
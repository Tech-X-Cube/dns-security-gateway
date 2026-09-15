
"""
DNS Security Gateway
Security Engine
"""

from pathlib import Path
import importlib.util
import sys


# =========================================================
# PATHS
# =========================================================

SECURITY_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SECURITY_DIR.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# =========================================================
# MODULE LOADER
# =========================================================

def load_module(name, path):

    if not path.exists():
        raise FileNotFoundError(
            f"Required file not found: {path}"
        )

    spec = importlib.util.spec_from_file_location(
        name,
        path
    )

    if spec is None or spec.loader is None:
        raise ImportError(
            f"Could not load module: {path}"
        )

    module = importlib.util.module_from_spec(spec)

    sys.modules[name] = module

    spec.loader.exec_module(module)

    return module


# =========================================================
# LOAD BLOCKLIST
# =========================================================

blocklist_module = load_module(
    "security_blocklist",
    SECURITY_DIR / "blocklist" / "engine.py"
)

BlocklistEngine = blocklist_module.BlocklistEngine


# =========================================================
# LOAD DGA DETECTOR
# =========================================================

dga_module = load_module(
    "security_dga",
    SECURITY_DIR / "dga" / "detector.py"
)

DGADetector = dga_module.DGADetector


# =========================================================
# LOAD ML PREDICTOR
# =========================================================

ml_module = load_module(
    "security_ml_predictor",
    SECURITY_DIR / "ml" / "predictor.py"
)

XGBoostDomainPredictor = (
    ml_module.XGBoostDomainPredictor
)


# =========================================================
# LOAD DNS TUNNEL DETECTOR
# =========================================================

tunnel_module = load_module(
    "security_tunnel",
    SECURITY_DIR / "tunnel" / "detector.py"
)

TunnelDetector = tunnel_module.TunnelDetector


# =========================================================
# SECURITY ENGINE
# =========================================================

class SecurityEngine:
    """
    Combines:

    1. Blocklist
    2. DGA detection
    3. XGBoost ML
    4. DNS tunnel detection
    """

    def __init__(self, blocklist=None):

        print("[SECURITY] Initializing Security Engine...")

        # -------------------------------------------------
        # BLOCKLIST
        # -------------------------------------------------

        self.blocklist = (
            blocklist
            if blocklist is not None
            else BlocklistEngine()
        )

        # -------------------------------------------------
        # DGA
        # -------------------------------------------------

        self.dga = DGADetector()

        # -------------------------------------------------
        # ML
        # -------------------------------------------------

        try:

            self.ml = XGBoostDomainPredictor()

        except Exception as e:

            print(f"[ML] Warning: {e}")

            self.ml = None

        # -------------------------------------------------
        # DNS TUNNEL
        # -------------------------------------------------

        self.tunnel = TunnelDetector()

        print("[SECURITY] Security Engine initialized.")


    # =====================================================
    # VALIDATE DOMAIN
    # =====================================================

    def _valid_domain(self, domain):

        if not isinstance(domain, str):
            return False

        domain = (
            domain
            .strip()
            .lower()
            .rstrip(".")
        )

        if not domain:
            return False

        if "_" in domain:
            return False

        if " " in domain:
            return False

        if "." not in domain:
            return False

        if len(domain) > 253:
            return False

        return True


    # =====================================================
    # BLOCKLIST CHECK
    # =====================================================

    def _check_blocklist(self, domain):

        try:

            result = self.blocklist.check_domain(
                domain
            )

            if isinstance(result, bool):
                return result

            if isinstance(result, dict):

                return (
                    result.get("blocked", False)
                    or result.get("is_blocked", False)
                )

        except Exception:
            pass

        return False


    # =====================================================
    # DGA CHECK
    # =====================================================

    def _check_dga(self, domain):

        try:

            # IMPORTANT:
            # Our DGADetector uses check_domain()

            if hasattr(self.dga, "check_domain"):

                return self.dga.check_domain(
                    domain
                )

            # Compatibility with other detector versions

            if hasattr(self.dga, "analyze"):

                return self.dga.analyze(
                    domain
                )

            if hasattr(self.dga, "detect"):

                return self.dga.detect(
                    domain
                )

            if hasattr(self.dga, "check"):

                return self.dga.check(
                    domain
                )

        except Exception as e:

            print(f"[DGA] Warning: {e}")

        return {
            "domain": domain,
            "is_suspicious": False,
            "risk": "LOW",
            "score": 0,
            "reason": "DGA detector unavailable"
        }


    # =====================================================
    # ML CHECK
    # =====================================================

    def _check_ml(self, domain):

        if self.ml is None:

            return {
                "domain": domain,
                "status": "UNAVAILABLE",
                "risk": "LOW",
                "prediction": 0,
                "suspicious_probability": 0
            }

        try:

            return self.ml.predict(
                domain
            )

        except Exception as e:

            print(f"[ML] Warning: {e}")

            return {
                "domain": domain,
                "status": "UNAVAILABLE",
                "risk": "LOW",
                "prediction": 0,
                "suspicious_probability": 0
            }


    # =====================================================
    # DNS TUNNEL CHECK
    # =====================================================

    def _check_tunnel(self, domain):

        try:

            if hasattr(self.tunnel, "analyze"):

                return self.tunnel.analyze(
                    domain
                )

            if hasattr(self.tunnel, "detect"):

                return self.tunnel.detect(
                    domain
                )

            if hasattr(self.tunnel, "check"):

                return self.tunnel.check(
                    domain
                )

        except Exception as e:

            print(f"[TUNNEL] Warning: {e}")

        return {
            "domain": domain,
            "status": "NORMAL",
            "suspicious": False,
            "score": 0
        }


    # =====================================================
    # MAIN SECURITY CHECK
    # =====================================================

    def check_domain(self, domain):

        domain = (
            str(domain)
            .strip()
            .lower()
            .rstrip(".")
        )

        print()
        print("[SECURITY] Checking domain:")
        print(f"[SECURITY] {domain}")


        # -------------------------------------------------
        # INVALID DOMAIN
        # -------------------------------------------------

        if not self._valid_domain(domain):

            print(
                f"[SECURITY] BLOCKED: {domain} "
                "| Invalid domain format"
            )

            return {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Invalid domain format",
                "risk_score": 100
            }


        # -------------------------------------------------
        # BLOCKLIST
        # -------------------------------------------------

        blocked = self._check_blocklist(
            domain
        )

        if blocked:

            print(
                f"[SECURITY] BLOCKED: {domain} "
                "| Blocklist match"
            )

            return {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Domain found in threat blocklist",
                "risk_score": 100,
                "blocklist": {
                    "blocked": True
                }
            }


        # -------------------------------------------------
        # DGA
        # -------------------------------------------------

        dga_result = self._check_dga(
            domain
        )

        dga_score = float(
            dga_result.get("score", 0)
            if isinstance(dga_result, dict)
            else 0
        )


        # -------------------------------------------------
        # ML
        # -------------------------------------------------

        ml_result = self._check_ml(
            domain
        )

        ml_probability = float(
            ml_result.get(
                "suspicious_probability",
                0
            )
            if isinstance(ml_result, dict)
            else 0
        )


        # -------------------------------------------------
        # TUNNEL
        # -------------------------------------------------

        tunnel_result = self._check_tunnel(
            domain
        )

        tunnel_score = float(
            tunnel_result.get("score", 0)
            if isinstance(tunnel_result, dict)
            else 0
        )


        # -------------------------------------------------
        # RISK SCORE
        # -------------------------------------------------

        risk_score = (
            (dga_score * 0.40)
            + (ml_probability * 0.40)
            + (tunnel_score * 0.20)
        )

        risk_score = round(
            min(100, risk_score),
            2
        )


        # -------------------------------------------------
        # THREAT DECISION
        # -------------------------------------------------

        dga_high = (
            isinstance(dga_result, dict)
            and (
                dga_result.get(
                    "is_suspicious"
                ) is True

                or dga_score >= 70
            )
        )


        ml_high = (
            isinstance(ml_result, dict)
            and (
                ml_result.get(
                    "status"
                ) == "SUSPICIOUS"

                or ml_result.get(
                    "prediction"
                ) == 1
            )

            and ml_probability >= 70
        )


        tunnel_high = (
            isinstance(tunnel_result, dict)
            and (
                tunnel_result.get(
                    "suspicious"
                ) is True

                or tunnel_score >= 70
            )
        )


        reasons = []


        if dga_high:

            reasons.append(
                "DGA detector identified suspicious "
                "domain characteristics"
            )


        if ml_high:

            reasons.append(
                "ML model identified suspicious domain"
            )


        if tunnel_high:

            reasons.append(
                "DNS tunnelling indicators detected"
            )


        # -------------------------------------------------
        # BLOCK HIGH RISK
        # -------------------------------------------------

        if (
            dga_high
            or ml_high
            or tunnel_high
            or risk_score >= 70
        ):

            reason = "; ".join(
                reasons
            )

            if not reason:

                reason = (
                    "High security risk detected"
                )


            print(
                f"[SECURITY] BLOCKED: {domain} "
                f"| Risk={risk_score}"
            )

            return {
                "domain": domain,
                "status": "BLOCK",
                "reason": reason,
                "risk_score": risk_score,
                "dga": dga_result,
                "ml": ml_result,
                "tunnel": tunnel_result
            }


        # -------------------------------------------------
        # ALLOW
        # -------------------------------------------------

        print(
            f"[SECURITY] ALLOWED: {domain} "
            f"| Risk={risk_score}"
        )

        return {
            "domain": domain,
            "status": "ALLOW",
            "reason": (
                "No high-confidence security threat detected"
            ),
            "risk_score": risk_score,
            "dga": dga_result,
            "ml": ml_result,
            "tunnel": tunnel_result
        }


# =========================================================
# TEST
# =========================================================

def test_security_engine():

    print("=" * 60)

    print(
        "DNS SECURITY GATEWAY"
    )

    print(
        "SECURITY ENGINE TEST"
    )

    print("=" * 60)


    engine = SecurityEngine()


    test_domains = [

        "google.com",

        "example.com",

        "xj39akd92mql9283746.com",

        "cvyh1po636avyrsxebwbkn7.ddns.net",

        "invalid_domain"

    ]


    for domain in test_domains:

        print()

        print("-" * 60)

        print(
            f"TEST DOMAIN: {domain}"
        )


        result = engine.check_domain(
            domain
        )


        print(
            f"RESULT : {result['status']}"
        )

        print(
            f"RISK   : {result['risk_score']}"
        )

        print(
            f"REASON : {result['reason']}"
        )


    print()

    print("=" * 60)

    print(
        "SECURITY ENGINE TEST COMPLETE"
    )

    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    test_security_engine()


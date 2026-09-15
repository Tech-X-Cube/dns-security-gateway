
"""
DNS Security Gateway
Security Engine

Combines:
1. Threat Blocklist
2. DGA Detection
3. XGBoost ML Detection
4. DNS Tunnel Detection
"""

from pathlib import Path
import importlib.util
import sys


# =========================================================
# PATHS
# =========================================================

SECURITY_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SECURITY_DIR.parent


# =========================================================
# MODULE LOADER
# =========================================================

def load_module(module_name, file_path):

    if not file_path.exists():
        raise FileNotFoundError(
            f"Required file not found: {file_path}"
        )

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


# =========================================================
# LOAD DNS TUNNEL DETECTOR
# =========================================================

tunnel_module = load_module(
    "security_tunnel",
    SECURITY_DIR / "tunnel" / "detector.py"
)

DNSTunnelDetector = tunnel_module.DNSTunnelDetector


# =========================================================
# SECURITY ENGINE
# =========================================================

class SecurityEngine:
    """
    Combines multiple DNS security detection layers.
    """

    def __init__(
        self,
        blocklist=None
    ):

        print(
            "[SECURITY] Initializing Security Engine..."
        )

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

        self.ml = None

        try:

            if hasattr(
                ml_module,
                "XGBoostDomainPredictor"
            ):

                self.ml = (
                    ml_module
                    .XGBoostDomainPredictor()
                )

            elif hasattr(
                ml_module,
                "MLPredictor"
            ):

                self.ml = (
                    ml_module
                    .MLPredictor()
                )

            elif hasattr(
                ml_module,
                "XGBoostPredictor"
            ):

                self.ml = (
                    ml_module
                    .XGBoostPredictor()
                )

            elif hasattr(
                ml_module,
                "Predictor"
            ):

                self.ml = (
                    ml_module
                    .Predictor()
                )

        except Exception as e:

            print(
                f"[ML] Warning: {e}"
            )

            self.ml = None

        # -------------------------------------------------
        # DNS TUNNEL
        # -------------------------------------------------

        self.tunnel = DNSTunnelDetector()

        print(
            "[SECURITY] Security Engine initialized."
        )

    # =====================================================
    # BLOCKLIST CHECK
    # =====================================================

    def _check_blocklist(self, domain):

        try:

            if hasattr(
                self.blocklist,
                "is_blocked"
            ):

                return self.blocklist.is_blocked(
                    domain
                )

            if hasattr(
                self.blocklist,
                "check_domain"
            ):

                return self.blocklist.check_domain(
                    domain
                )

            if hasattr(
                self.blocklist,
                "check"
            ):

                return self.blocklist.check(
                    domain
                )

        except Exception as e:

            print(
                f"[BLOCKLIST] Warning: {e}"
            )

        return False

    # =====================================================
    # DGA CHECK
    # =====================================================

    def _check_dga(self, domain):

        try:

            # Your DGADetector uses check_domain().
            if hasattr(
                self.dga,
                "check_domain"
            ):

                return self.dga.check_domain(
                    domain
                )

            if hasattr(
                self.dga,
                "analyze"
            ):

                return self.dga.analyze(
                    domain
                )

            if hasattr(
                self.dga,
                "detect"
            ):

                return self.dga.detect(
                    domain
                )

            if hasattr(
                self.dga,
                "check"
            ):

                return self.dga.check(
                    domain
                )

        except Exception as e:

            print(
                f"[DGA] Warning: {e}"
            )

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
                "suspicious_probability": 0,
                "confidence": 0
            }

        try:

            if hasattr(
                self.ml,
                "predict"
            ):

                return self.ml.predict(
                    domain
                )

            if hasattr(
                self.ml,
                "predict_domain"
            ):

                return self.ml.predict_domain(
                    domain
                )

        except Exception as e:

            print(
                f"[ML] Warning: {e}"
            )

        return {
            "domain": domain,
            "status": "UNAVAILABLE",
            "risk": "LOW",
            "prediction": 0,
            "suspicious_probability": 0,
            "confidence": 0
        }

    # =====================================================
    # DNS TUNNEL CHECK
    # =====================================================

    def _check_tunnel(self, domain):

        try:

            if hasattr(
                self.tunnel,
                "check_domain"
            ):

                return self.tunnel.check_domain(
                    domain
                )

            if hasattr(
                self.tunnel,
                "analyze"
            ):

                return self.tunnel.analyze(
                    domain
                )

            if hasattr(
                self.tunnel,
                "detect"
            ):

                return self.tunnel.detect(
                    domain
                )

            if hasattr(
                self.tunnel,
                "check"
            ):

                return self.tunnel.check(
                    domain
                )

        except Exception as e:

            print(
                f"[TUNNEL] Warning: {e}"
            )

        return {
            "domain": domain,
            "status": "NORMAL",
            "suspicious": False,
            "score": 0
        }

    # =====================================================
    # DOMAIN VALIDATION
    # =====================================================

    def _valid_domain(self, domain):

        if not domain:
            return False

        if not isinstance(
            domain,
            str
        ):
            return False

        domain = domain.strip()

        if len(domain) > 253:
            return False

        if "." not in domain:
            return False

        labels = domain.rstrip(".").split(".")

        for label in labels:

            if not label:
                return False

            if len(label) > 63:
                return False

            if label.startswith("-"):
                return False

            if label.endswith("-"):
                return False

        return True

    # =====================================================
    # MAIN DOMAIN CHECK
    # =====================================================

    def check_domain(self, domain):

        print()
        print(
            "[SECURITY] Checking domain:"
        )
        print(
            f"[SECURITY] {domain}"
        )

        # -------------------------------------------------
        # VALIDATION
        # -------------------------------------------------

        if not self._valid_domain(domain):

            print(
                f"[SECURITY] BLOCKED: "
                f"{domain} | Invalid domain format"
            )

            return {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Invalid domain format",
                "risk_score": 100,
                "dga": None,
                "ml": None,
                "heuristics": None,
                "tunnel": None
            }

        domain = domain.strip().lower().rstrip(".")

        # -------------------------------------------------
        # BLOCKLIST
        # -------------------------------------------------

        blocklist_result = self._check_blocklist(
            domain
        )

        blocklisted = False

        if isinstance(
            blocklist_result,
            bool
        ):

            blocklisted = blocklist_result

        elif isinstance(
            blocklist_result,
            dict
        ):

            blocklisted = (
                blocklist_result.get(
                    "blocked",
                    False
                )
                or blocklist_result.get(
                    "is_blocked",
                    False
                )
                or blocklist_result.get(
                    "status"
                ) == "BLOCK"
            )

        # -------------------------------------------------
        # IMMEDIATE BLOCK
        # -------------------------------------------------

        if blocklisted:

            print(
                f"[SECURITY] BLOCKED: "
                f"{domain} | Blocklist match"
            )

            return {
                "domain": domain,
                "status": "BLOCK",
                "reason": "Domain found in threat blocklist",
                "risk_score": 100,
                "dga": None,
                "ml": None,
                "heuristics": None,
                "tunnel": None
            }

        # -------------------------------------------------
        # DGA
        # -------------------------------------------------

        dga_result = self._check_dga(
            domain
        )

        dga_score = 0.0

        if isinstance(
            dga_result,
            dict
        ):

            dga_score = float(
                dga_result.get(
                    "score",
                    0
                )
                or 0
            )

        # -------------------------------------------------
        # ML
        # -------------------------------------------------

        ml_result = self._check_ml(
            domain
        )

        ml_score = 0.0

        if isinstance(
            ml_result,
            dict
        ):

            suspicious_probability = (
                ml_result.get(
                    "suspicious_probability",
                    0
                )
                or 0
            )

            ml_score = float(
                suspicious_probability
            )

        # -------------------------------------------------
        # TUNNEL
        # -------------------------------------------------

        tunnel_result = self._check_tunnel(
            domain
        )

        tunnel_score = 0.0

        if isinstance(
            tunnel_result,
            dict
        ):

            tunnel_score = float(
                tunnel_result.get(
                    "score",
                    0
                )
                or 0
            )

        # -------------------------------------------------
        # COMBINED RISK SCORE
        # -------------------------------------------------

        risk_score = (
            (dga_score * 0.40)
            + (ml_score * 0.40)
            + (tunnel_score * 0.20)
        )

        risk_score = min(
            risk_score,
            100
        )

        # -------------------------------------------------
        # DETECTION FLAGS
        # -------------------------------------------------

        dga_high = (
            isinstance(
                dga_result,
                dict
            )
            and (
                dga_result.get(
                    "is_suspicious"
                ) is True
                or dga_score >= 70
            )
        )

        ml_high = (
            isinstance(
                ml_result,
                dict
            )
            and (
                ml_result.get(
                    "status"
                ) == "SUSPICIOUS"
                and ml_score >= 70
            )
        )

        tunnel_high = (
            isinstance(
                tunnel_result,
                dict
            )
            and (
                tunnel_result.get(
                    "suspicious"
                ) is True
                or tunnel_score >= 70
            )
        )

        # -------------------------------------------------
        # DECISION
        # -------------------------------------------------

        reasons = []

        if dga_high:

            reasons.append(
                "DGA detector identified suspicious domain characteristics"
            )

        if ml_high:

            reasons.append(
                "ML model identified suspicious domain"
            )

        if tunnel_high:

            reasons.append(
                "DNS tunnel detector identified suspicious activity"
            )

        if (
            dga_high
            or ml_high
            or tunnel_high
            or risk_score >= 70
        ):

            status = "BLOCK"

            reason = (
                "; ".join(reasons)
                if reasons
                else "High security risk detected"
            )

            print(
                f"[SECURITY] BLOCKED: "
                f"{domain} | Risk={risk_score:.2f}"
            )

        else:

            status = "ALLOW"

            reason = (
                "No high-confidence security threat detected"
            )

            print(
                f"[SECURITY] ALLOWED: "
                f"{domain} | Risk={risk_score:.2f}"
            )

        # -------------------------------------------------
        # RESULT
        # -------------------------------------------------

        return {
            "domain": domain,
            "status": status,
            "reason": reason,
            "risk_score": round(
                float(risk_score),
                2
            ),
            "dga": dga_result,
            "ml": ml_result,
            "heuristics": {},
            "tunnel": tunnel_result
        }


# =========================================================
# TEST
# =========================================================

def test_security_engine():

    print("=" * 60)
    print("DNS SECURITY GATEWAY")
    print("SECURITY ENGINE TEST")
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
    print("SECURITY ENGINE TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    test_security_engine()


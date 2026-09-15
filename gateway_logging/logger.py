"""
DNS Security Gateway
Gateway Logger

Records DNS security events for monitoring,
auditing, statistics, and dashboard integration.
"""

import json
from datetime import datetime, timezone
from pathlib import Path


# =========================================================
# PROJECT PATHS
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

LOG_DIRECTORY = PROJECT_ROOT / "database"

LOG_FILE = LOG_DIRECTORY / "dns_requests.log"


# =========================================================
# LOGGER
# =========================================================

class GatewayLogger:
    """Records DNS security events."""

    def __init__(self):
        """Initialize the gateway logger."""

        LOG_DIRECTORY.mkdir(
            parents=True,
            exist_ok=True
        )

        print("[LOGGER] Gateway Logger initialized.")
        print(f"[LOGGER] Log file: {LOG_FILE}")

    # =====================================================
    # LOG REQUEST
    # =====================================================

    def log_request(
        self,
        domain,
        security_status,
        action,
        reason,
        dga_detected=False,
        tunnel_detected=False
    ):
        """
        Record one DNS security event.
        """

        # -------------------------------------------------
        # NORMALIZE VALUES
        # -------------------------------------------------

        domain = str(domain).strip().lower()

        security_status = str(
            security_status
        ).upper()

        action = str(
            action
        ).upper()

        reason = str(reason)

        # -------------------------------------------------
        # CREATE EVENT
        # -------------------------------------------------

        event = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(
                timespec="seconds"
            ),

            "domain": domain,

            "security_status": security_status,

            "action": action,

            "reason": reason,

            "dga_detected": bool(
                dga_detected
            ),

            "tunnel_detected": bool(
                tunnel_detected
            )
        }

        # -------------------------------------------------
        # WRITE EVENT
        # -------------------------------------------------

        with open(
            LOG_FILE,
            "a",
            encoding="utf-8"
        ) as file:

            file.write(
                json.dumps(event) + "\n"
            )

        # -------------------------------------------------
        # CONSOLE OUTPUT
        # -------------------------------------------------

        print(
            f"[LOGGER] Event recorded: "
            f"{domain} -> {action}"
        )

        return event


# =========================================================
# READ LOGS
# =========================================================

def read_logs():
    """
    Read all recorded DNS security events.

    Returns:
        list[dict]: List of log events.
    """

    if not LOG_FILE.exists():
        return []

    events = []

    with open(
        LOG_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        for line in file:

            line = line.strip()

            if not line:
                continue

            try:

                event = json.loads(line)

                events.append(event)

            except json.JSONDecodeError:

                print(
                    "[LOGGER] Warning: "
                    "Invalid log entry skipped."
                )

    return events


# =========================================================
# CALCULATE STATISTICS
# =========================================================

def get_statistics():
    """
    Calculate dashboard statistics from recorded logs.
    """

    events = read_logs()

    total_requests = len(events)

    allowed_requests = 0

    blocked_requests = 0

    dga_detections = 0

    tunnel_detections = 0

    invalid_requests = 0

    for event in events:

        action = str(
            event.get(
                "action",
                ""
            )
        ).upper()

        # ---------------------------------------------
        # ALLOW / BLOCK
        # ---------------------------------------------

        if action == "ALLOW":

            allowed_requests += 1

        elif action == "BLOCK":

            blocked_requests += 1

        # ---------------------------------------------
        # DGA
        # ---------------------------------------------

        if event.get(
            "dga_detected",
            False
        ):

            dga_detections += 1

        # ---------------------------------------------
        # DNS TUNNEL
        # ---------------------------------------------

        if event.get(
            "tunnel_detected",
            False
        ):

            tunnel_detections += 1

        # ---------------------------------------------
        # INVALID
        # ---------------------------------------------

        if action == "INVALID":

            invalid_requests += 1

    return {
        "total_requests": total_requests,

        "allowed_requests": allowed_requests,

        "blocked_requests": blocked_requests,

        "dga_detections": dga_detections,

        "tunnel_detections": tunnel_detections,

        "invalid_requests": invalid_requests
    }


# =========================================================
# TEST
# =========================================================

def test_logger():

    print("=" * 60)

    print(
        "DNS SECURITY GATEWAY - LOGGER TEST"
    )

    print("=" * 60)

    logger = GatewayLogger()

    # -----------------------------------------------------
    # TEST EVENT
    # -----------------------------------------------------

    event = logger.log_request(
        domain="example.com",

        security_status="ALLOW",

        action="ALLOW",

        reason="No security threat detected",

        dga_detected=False,

        tunnel_detected=False
    )

    print()

    print("Recorded event:")

    print(
        json.dumps(
            event,
            indent=2
        )
    )

    # -----------------------------------------------------
    # STATISTICS
    # -----------------------------------------------------

    print()

    print("Current statistics:")

    print(
        json.dumps(
            get_statistics(),
            indent=2
        )
    )

    print()

    print("=" * 60)

    print(
        "LOGGER TEST COMPLETE"
    )

    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    test_logger()
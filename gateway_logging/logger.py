"""
DNS Security Gateway
Gateway Logger

Records DNS security events for monitoring,
auditing, and future dashboard integration.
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

    # -----------------------------------------------------
    # LOG REQUEST
    # -----------------------------------------------------

    def log_request(
        self,
        domain,
        security_status,
        action,
        reason
    ):
        """
        Record one DNS security event.

        Args:
            domain (str):
                Requested domain.

            security_status (str):
                Result from the Security Engine.

            action (str):
                Final ALLOW or BLOCK decision.

            reason (str):
                Reason for the decision.

        Returns:
            dict:
                Recorded event.
        """

        # Normalize values.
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
# TEST
# =========================================================

def test_logger():
    """Test the Gateway Logger."""

    print("=" * 60)
    print("DNS SECURITY GATEWAY - LOGGER TEST")
    print("=" * 60)

    logger = GatewayLogger()

    # -----------------------------------------------------
    # TEST 1 - ALLOW EVENT
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 1 - ALLOW EVENT")
    print("=" * 60)

    event = logger.log_request(
        domain="example.com",
        security_status="ALLOW",
        action="ALLOW",
        reason="No basic security rule matched"
    )

    print()
    print("Log event:")
    print(
        json.dumps(
            event,
            indent=2
        )
    )

    # -----------------------------------------------------
    # TEST 2 - BLOCK EVENT
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 2 - BLOCK EVENT")
    print("=" * 60)

    event = logger.log_request(
        domain="malicious.example",
        security_status="BLOCK",
        action="BLOCK",
        reason="Domain found in local blocklist"
    )

    print()
    print("Log event:")
    print(
        json.dumps(
            event,
            indent=2
        )
    )

    # -----------------------------------------------------
    # TEST 3 - READ LOGS
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("TEST 3 - READ LOG FILE")
    print("=" * 60)

    events = read_logs()

    print(
        f"Total log events: {len(events)}"
    )

    if events:

        print()
        print("Latest event:")

        print(
            json.dumps(
                events[-1],
                indent=2
            )
        )

    # -----------------------------------------------------
    # COMPLETE
    # -----------------------------------------------------

    print()
    print("=" * 60)
    print("LOGGER TEST COMPLETE")
    print("=" * 60)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    test_logger()
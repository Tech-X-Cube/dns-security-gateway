"""
Passive analysis

Reads the DNS request log and prints a short summary.
It does not send or intercept live network traffic.
"""

import json
from collections import Counter
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_ROOT / "database" / "dns_requests.log"


def load_events():
    """Load recorded DNS events from the log file."""

    if not LOG_FILE.exists():
        return []

    events = []

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return events


def summarize_events(events):
    """Count ALLOW vs BLOCK decisions."""

    actions = Counter(event.get("action", "UNKNOWN") for event in events)

    return {
        "total_events": len(events),
        "actions": dict(actions),
    }


def print_summary():
    """Print a passive log summary."""

    events = load_events()
    summary = summarize_events(events)

    print("=" * 60)
    print("PASSIVE ANALYSIS SUMMARY")
    print("=" * 60)
    print(f"Log file      : {LOG_FILE}")
    print(f"Total events  : {summary['total_events']}")
    print(f"Actions       : {summary['actions']}")
    print("=" * 60)

    return summary


if __name__ == "__main__":
    print_summary()

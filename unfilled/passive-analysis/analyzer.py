"""
Passive analysis (unfilled)

Read the DNS request log and print a short summary.
Do not send or intercept live network traffic.
"""


def load_events():
    """Load recorded DNS events from the log file."""
    # TODO: read database/dns_requests.log
    raise NotImplementedError


def summarize_events(events):
    """Count ALLOW vs BLOCK decisions."""
    # TODO: count actions
    raise NotImplementedError


def print_summary():
    """Print a passive log summary."""
    # TODO: load events and print totals
    raise NotImplementedError


if __name__ == "__main__":
    print_summary()

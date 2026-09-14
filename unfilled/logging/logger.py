"""
Gateway Logger (unfilled)
"""


class GatewayLogger:
    """Records DNS security events."""

    def __init__(self):
        # TODO: create database/ if needed
        # TODO: remember the log file path
        pass

    def log_request(self, domain, security_status, action, reason):
        """Write one JSON event to the log file."""
        # TODO: build timestamp, domain, status, action, reason
        # TODO: append one JSON line to database/dns_requests.log
        raise NotImplementedError

""""
Audit logging helpers for the DNS security gateway.
"""

from .logger import GatewayLogger


_gateway_logger = GatewayLogger()


def record_event(event: str) -> None:
    """Record an auditable application event."""

    _gateway_logger.log_request(
        domain="-",
        security_status="INFO",
        action="EVENT",
        reason=event,
    )
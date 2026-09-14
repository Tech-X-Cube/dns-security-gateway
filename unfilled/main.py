"""
DNS Security Gateway
Main Application (unfilled)

Fill in this file after the other packages are implemented.
"""


def process_dns_request(domain):
    """Process one DNS request through security, policy, cache, and resolve."""
    # TODO: run security check
    # TODO: make policy decision
    # TODO: block without resolving if needed
    # TODO: check cache
    # TODO: resolve allowed domains
    # TODO: store result in cache
    # TODO: write an audit log event
    raise NotImplementedError


def start_gateway():
    """Start the DNS Security Gateway."""
    # TODO: initialize handler, cache, blocklist, security, policy, logger
    # TODO: run test domains
    raise NotImplementedError


if __name__ == "__main__":
    start_gateway()

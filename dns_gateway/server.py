"""
DNS Security Gateway
DNS Server

Receives DNS queries and sends them through the
Gateway Controller.

Flow:

DNS Client
    ↓
DNS Server
    ↓
Gateway Controller
    ↓
Security Engine
    ↓
Policy Engine
    ↓
ALLOW / BLOCK
    ↓
DNS Resolver
    ↓
DNS Response
"""

import socket
import struct
import sys
from pathlib import Path


# ============================================================
# PROJECT ROOT
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ============================================================
# IMPORT GATEWAY CONTROLLER
# ============================================================

from gateway.controller import GatewayController


# ============================================================
# DNS SERVER CONFIGURATION
# ============================================================

HOST = "127.0.0.1"

# 5353 is used for development/testing.
# Port 53 normally requires administrator privileges.
PORT = 5353


# ============================================================
# DNS NAME PARSER
# ============================================================

def parse_dns_name(data, offset):
    """
    Extract a domain name from a DNS packet.

    Returns:
        domain_name, new_offset
    """

    labels = []
    jumped = False
    original_offset = offset

    while True:

        if offset >= len(data):
            raise ValueError("Invalid DNS packet")

        length = data[offset]

        # End of domain name
        if length == 0:

            offset += 1

            if jumped:
                return ".".join(labels), original_offset + 2

            return ".".join(labels), offset

        # DNS compression pointer
        if (length & 0xC0) == 0xC0:

            if offset + 1 >= len(data):
                raise ValueError("Invalid DNS compression pointer")

            pointer = ((length & 0x3F) << 8) | data[offset + 1]

            if not jumped:
                original_offset = offset + 2

            offset = pointer
            jumped = True
            continue

        # Normal label
        offset += 1

        if offset + length > len(data):
            raise ValueError("Invalid DNS label")

        label = data[offset:offset + length].decode(
            "utf-8",
            errors="ignore"
        )

        labels.append(label)

        offset += length


# ============================================================
# BUILD DNS RESPONSE
# ============================================================

def build_dns_response(
    request,
    addresses,
    blocked=False
):
    """
    Build a DNS response packet.

    For ALLOW:
        Returns A records.

    For BLOCK:
        Returns an empty successful DNS response.

    This is a development implementation for
    local gateway testing.
    """

    if len(request) < 12:
        raise ValueError("Invalid DNS request")

    transaction_id = request[:2]

    # --------------------------------------------------------
    # FLAGS
    # --------------------------------------------------------

    # Response + recursion available
    flags = 0x8180

    # If blocked, return no answers.
    if blocked:
        answer_count = 0
    else:
        answer_count = len(addresses)

    # --------------------------------------------------------
    # HEADER
    # --------------------------------------------------------

    header = struct.pack(
        "!HHHHHH",
        int.from_bytes(transaction_id, "big"),
        flags,
        1,                  # Questions
        answer_count,       # Answers
        0,                  # Authority
        0                   # Additional
    )

    # --------------------------------------------------------
    # QUESTION
    # --------------------------------------------------------

    question_start = 12

    _, question_end = parse_dns_name(
        request,
        question_start
    )

    # QTYPE + QCLASS
    question_end += 4

    question = request[
        question_start:question_end
    ]

    # --------------------------------------------------------
    # ANSWERS
    # --------------------------------------------------------

    answers = b""

    if not blocked:

        for address in addresses:

            try:

                ip_bytes = socket.inet_aton(address)

            except OSError:
                continue

            # Pointer to domain name in question
            name = b"\xc0\x0c"

            # TYPE A
            record_type = struct.pack(
                "!H",
                1
            )

            # CLASS IN
            record_class = struct.pack(
                "!H",
                1
            )

            # TTL = 60 seconds
            ttl = struct.pack(
                "!I",
                60
            )

            # IPv4 length
            data_length = struct.pack(
                "!H",
                4
            )

            answers += (
                name
                + record_type
                + record_class
                + ttl
                + data_length
                + ip_bytes
            )

    return (
        header
        + question
        + answers
    )


# ============================================================
# DNS SERVER
# ============================================================

class DNSServer:

    def __init__(
        self,
        host=HOST,
        port=PORT
    ):

        self.host = host
        self.port = port

        print(
            "[DNS SERVER] Initializing..."
        )

        self.gateway = GatewayController()

        print(
            "[DNS SERVER] Ready."
        )

    # ========================================================
    # PROCESS DNS PACKET
    # ========================================================

    def process_packet(
        self,
        request
    ):
        """
        Process one DNS packet.
        """

        if len(request) < 12:

            print(
                "[DNS SERVER] Invalid DNS packet."
            )

            return None

        try:

            # ------------------------------------------------
            # EXTRACT DOMAIN
            # ------------------------------------------------

            domain, question_end = parse_dns_name(
                request,
                12
            )

            print()
            print("=" * 60)

            print(
                f"[DNS SERVER] DNS Query: {domain}"
            )

            print("=" * 60)

            # ------------------------------------------------
            # SEND TO GATEWAY
            # ------------------------------------------------

            result = self.gateway.process_request(
                domain
            )

            action = result.get(
                "action",
                "BLOCK"
            )

            # ------------------------------------------------
            # BLOCK
            # ------------------------------------------------

            if action == "BLOCK":

                print(
                    f"[DNS SERVER] BLOCKED: {domain}"
                )

                return build_dns_response(
                    request,
                    [],
                    blocked=True
                )

            # ------------------------------------------------
            # ALLOW
            # ------------------------------------------------

            addresses = result.get(
                "dns_response",
                []
            )

            print(
                f"[DNS SERVER] ALLOWED: {domain}"
            )

            print(
                f"[DNS SERVER] Addresses: {addresses}"
            )

            return build_dns_response(
                request,
                addresses,
                blocked=False
            )

        except Exception as error:

            print(
                f"[DNS SERVER] Error: {error}"
            )

            # Fail closed:
            # return an empty DNS response.
            try:

                return build_dns_response(
                    request,
                    [],
                    blocked=True
                )

            except Exception:

                return None

    # ========================================================
    # START SERVER
    # ========================================================

    def start(self):

        print()
        print("=" * 60)
        print("       DNS SECURITY GATEWAY SERVER")
        print("=" * 60)

        print(
            f"Listening on : {self.host}:{self.port}"
        )

        print(
            "Protocol     : UDP"
        )

        print(
            "Status       : RUNNING"
        )

        print(
            "Press CTRL+C to stop."
        )

        print("=" * 60)

        # ----------------------------------------------------
        # UDP SOCKET
        # ----------------------------------------------------

        server_socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        )

        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        server_socket.bind(
            (self.host, self.port)
        )

        try:

            while True:

                request, client_address = (
                    server_socket.recvfrom(4096)
                )

                print()
                print(
                    f"[DNS SERVER] Request from "
                    f"{client_address}"
                )

                response = self.process_packet(
                    request
                )

                if response is not None:

                    server_socket.sendto(
                        response,
                        client_address
                    )

                    print(
                        "[DNS SERVER] Response sent."
                    )

        except KeyboardInterrupt:

            print()
            print(
                "[DNS SERVER] Shutting down..."
            )

        finally:

            server_socket.close()

            print(
                "[DNS SERVER] Server stopped."
            )


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    server = DNSServer()

    server.start()
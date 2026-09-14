"""Application settings."""

import os
from pathlib import Path


APP_NAME = "dns-security-gateway"
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

BLOCKLIST_FILE = (
    PROJECT_ROOT
    / "backend"
    / "data"
    / "processed"
    / "blocked_domains.txt"
)

LOG_DIRECTORY = PROJECT_ROOT / "database"
LOG_FILE = LOG_DIRECTORY / "dns_requests.log"

CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "60"))
GATEWAY_MODE = os.getenv("GATEWAY_MODE", "DEVELOPMENT")

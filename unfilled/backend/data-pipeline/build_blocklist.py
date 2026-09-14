"""
Build processed blocklist (unfilled)

Read threat-feed files and write unique hostnames.
"""

from pathlib import Path

RAW_FILE = Path("backend/data/raw/urlhaus.txt")
OUTPUT_FILE = Path("backend/data/processed/blocked_domains.txt")


def extract_hosts():
    """Extract unique hostnames from the raw feed."""
    # TODO: skip comments and empty lines
    # TODO: parse URLs and collect hostnames
    raise NotImplementedError


def main():
    """Write backend/data/processed/blocked_domains.txt."""
    # TODO: create the output folder
    # TODO: write sorted unique hosts
    raise NotImplementedError


if __name__ == "__main__":
    main()

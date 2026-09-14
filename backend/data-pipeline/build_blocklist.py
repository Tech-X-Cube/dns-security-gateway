import csv
from urllib.parse import urlparse
from pathlib import Path

RAW_FILE = Path("backend/data/raw/urlhaus.txt")
OUTPUT_FILE = Path("backend/data/processed/blocked_domains.txt")


def extract_hosts():
    hosts = set()

    with open(RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for row in csv.reader(f):
            # Skip comments and empty lines
            if not row or row[0].startswith("#"):
                continue

            # URLhaus CSV structure:
            # id, dateadded, url, url_status, ...
            if len(row) < 3:
                continue

            url = row[2].strip()

            if not url.startswith(("http://", "https://")):
                continue

            try:
                hostname = urlparse(url).hostname

                if hostname:
                    hosts.add(hostname.lower())

            except Exception:
                continue

    return hosts


def main():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    hosts = extract_hosts()

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for host in sorted(hosts):
            f.write(host + "\n")

    print(f"Extracted {len(hosts)} unique hosts")
    print(f"Saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
"""
DNS Security Gateway
Blocklist Engine

Loads real threat indicators from the processed blocklist
and checks requested domains against them.
"""

from pathlib import Path


class BlocklistEngine:
    """Manages the local DNS security blocklist."""

    def __init__(self, blocklist_file=None):
        """Initialize the blocklist engine."""

        if blocklist_file is None:
            project_root = Path(__file__).resolve().parents[2]

            blocklist_file = (
                project_root
                / "backend"
                / "data"
                / "processed"
                / "blocked_domains.txt"
            )

        self.blocklist_file = Path(blocklist_file)

        self.blocked_domains = set()

        self.load_blocklist()

        print(
            f"[BLOCKLIST] Blocklist Engine initialized."
        )

    def normalize_domain(self, domain):
        """Normalize a domain name."""

        if not domain:
            return ""

        domain = str(domain).strip().lower()

        # Remove trailing DNS dot
        domain = domain.rstrip(".")

        return domain

    def load_blocklist(self):
        """Load blocked domains from the processed blocklist file."""

        if not self.blocklist_file.exists():
            raise FileNotFoundError(
                f"Blocklist file not found:\n"
                f"{self.blocklist_file}"
            )

        with open(
            self.blocklist_file,
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as file:

            for line in file:

                domain = self.normalize_domain(line)

                if domain:
                    self.blocked_domains.add(domain)

        print(
            f"[BLOCKLIST] Loaded "
            f"{len(self.blocked_domains)} blocked hosts."
        )

    def is_blocked(self, domain):
        """Return True if the domain exists in the blocklist."""

        domain = self.normalize_domain(domain)

        if not domain:
            return False

        if domain in self.blocked_domains:

            print(
                f"[BLOCKLIST] BLOCKED: {domain}"
            )

            return True

        print(
            f"[BLOCKLIST] ALLOWED: {domain}"
        )

        return False

    def add_domain(self, domain):
        """Add a domain to the in-memory blocklist."""

        domain = self.normalize_domain(domain)

        if domain:
            self.blocked_domains.add(domain)

            print(
                f"[BLOCKLIST] Added: {domain}"
            )

    def remove_domain(self, domain):
        """Remove a domain from the in-memory blocklist."""

        domain = self.normalize_domain(domain)

        if domain in self.blocked_domains:

            self.blocked_domains.remove(domain)

            print(
                f"[BLOCKLIST] Removed: {domain}"
            )

    def get_blocked_domains(self):
        """Return all blocked domains."""

        return sorted(self.blocked_domains)

    def count(self):
        """Return the number of blocked hosts."""

        return len(self.blocked_domains)


if __name__ == "__main__":

    print("=" * 60)
    print("BLOCKLIST ENGINE TEST")
    print("=" * 60)

    try:

        blocklist = BlocklistEngine()

        print()
        print(
            f"Total blocked hosts: "
            f"{blocklist.count()}"
        )

        print()
        print("Testing safe domain:")

        blocklist.is_blocked("example.com")

        print()
        print("Testing known blocklist entry:")

        first_domain = next(
            iter(blocklist.blocked_domains)
        )

        blocklist.is_blocked(first_domain)

        print()
        print("=" * 60)
        print("BLOCKLIST ENGINE TEST COMPLETE")
        print("=" * 60)

    except FileNotFoundError as error:

        print()
        print("[ERROR]")
        print(error)
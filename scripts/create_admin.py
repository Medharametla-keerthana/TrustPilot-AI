
"""Secure one-time setup for the first TrustPilot AI administrator."""

import getpass
import sys
from pathlib import Path

# Add the project root so this script can import security.auth.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from security.auth import create_initial_admin


def main():
    print("\n===================================")
    print("   TrustPilot AI - Admin Setup")
    print("===================================\n")

    username = input("Enter admin username: ").strip()

    password = getpass.getpass("Enter admin password: ")
    confirm_password = getpass.getpass("Confirm admin password: ")

    if password != confirm_password:
        print("\nError: Passwords do not match.")
        return

    try:
        admin = create_initial_admin(username, password)

        print("\nAdministrator created successfully!")
        print("Username:", admin["username"])
        print("Role:", admin["role"])
        print("\nYou can now log in to TrustPilot AI.")

    except (ValueError, OSError) as error:
        print("\nAdmin setup failed:", error)


if __name__ == "__main__":
    main()

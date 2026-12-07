"""Vulnerable Dependency Triage Agent: command line entry point.

Usage: python app.py <requirements.txt | package-lock.json>
"""

import sys

from dependency_parser import parse_dependency_file


def main():
    """Print the pinned packages found in the file given on the command line."""
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        packages, skipped = parse_dependency_file(sys.argv[1])
    except (OSError, ValueError) as error:
        sys.exit(f"Error: {error}")

    for package in packages:
        print(f"{package['ecosystem']}: {package['name']} {package['version']}")
    for entry in skipped:
        print(f"Skipped (no exact version): {entry}")


if __name__ == "__main__":
    main()

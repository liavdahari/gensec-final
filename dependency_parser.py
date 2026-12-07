"""Parse pinned packages from requirements.txt and package-lock.json files.

Only exact versions are returned, because a vulnerability lookup needs to know
which version is installed.
"""

import json
import re
from pathlib import Path

# "name==1.2.3", optionally with extras ("name[extra]==1.2.3").
# Ranges (>=, ~=) and wildcards (1.*) do not match.
PINNED_LINE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)$"
)


def parse_requirements(text):
    """Parse the contents of a requirements.txt file.

    Returns (packages, skipped): the pinned packages, and the lines that could
    not be checked, so they can be reported instead of silently ignored.
    """
    packages, skipped = [], []
    for raw_line in text.splitlines():
        # Drop comments, then environment markers, hashes and line continuations.
        line = re.sub(r"(^|\s)#.*", "", raw_line)
        line = re.split(r";|\s--hash|\\$", line)[0].strip()
        if not line or line.startswith("--hash"):
            continue
        match = PINNED_LINE.match(line)
        if match:
            name, version = match.groups()
            packages.append({"ecosystem": "PyPI", "name": name, "version": version})
        else:
            skipped.append(line)
    return packages, skipped


def parse_package_lock(text):
    """Parse the contents of an npm package-lock.json file (version 2 or 3).

    Returns (packages, skipped), like parse_requirements.
    """
    lock = json.loads(text)
    if "packages" not in lock:
        raise ValueError("Unsupported lock file: lockfileVersion 2 or 3 is required")

    found, skipped = set(), []
    for path, info in lock["packages"].items():
        # "" is the project itself and links point to local folders.
        if not path or info.get("link"):
            continue
        # "node_modules/a/node_modules/b" is package "b"; aliases carry "name".
        name = info.get("name") or path.split("node_modules/")[-1]
        if "version" in info:
            found.add((name, info["version"]))
        else:
            skipped.append(path)

    # The set removes copies of the same package installed in several places.
    packages = [
        {"ecosystem": "npm", "name": name, "version": version}
        for name, version in sorted(found)
    ]
    return packages, skipped


def parse_dependency_file(path):
    """Read a dependency file and pick the parser from its file name.

    Raises FileNotFoundError if the file is missing and ValueError if the file
    type or contents are not supported.
    """
    path = Path(path)
    if path.name == "package-lock.json":
        parser = parse_package_lock
    elif path.suffix == ".txt":
        parser = parse_requirements
    else:
        raise ValueError(f"Unsupported file: {path.name}")
    return parser(path.read_text(encoding="utf-8"))

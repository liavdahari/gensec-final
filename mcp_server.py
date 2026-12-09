"""MCP server exposing the dependency triage pipeline as agent tools.

Runs over stdio. Manifest paths come from an LLM, so they are confined to the
workspace directory in `TRIAGE_WORKSPACE` (default: the current directory).

Usage:
    python mcp_server.py
"""

import os
from pathlib import Path

from fastmcp import FastMCP

from dependency_parser import parse_dependency_file
from triage_agent import assess_package_risk, triage_dependencies
from vuln_lookup import lookup_package, lookup_packages

ECOSYSTEMS = ("PyPI", "npm")
MAX_ADVISORIES = 5

mcp = FastMCP("dependency_triage")


def _resolve_manifest(manifest_path):
    """Return the absolute manifest path, rejecting paths outside the workspace."""
    workspace = Path(os.environ.get("TRIAGE_WORKSPACE") or Path.cwd()).resolve()
    resolved = (workspace / manifest_path).resolve()
    if not resolved.is_relative_to(workspace):
        raise ValueError(f"Path is outside the workspace: {manifest_path}")
    return resolved


def _compact_package(assessment):
    """Trim a risk assessment to the fields an agent needs, to save tokens."""
    return {
        "ecosystem": assessment["ecosystem"],
        "name": assessment["name"],
        "version": assessment["version"],
        "priority": assessment["priority"],
        "status": assessment["upgrade_status"],
        "advisory_count": assessment["advisory_count"],
        "max_cvss": assessment["max_cvss"],
        "recommended_version": assessment["recommended_version"],
        "rationale": assessment["risk_rationale"],
        "top_advisories": [
            {
                "osv_id": advisory["osv_id"],
                "cve_ids": advisory["cve_ids"],
                "severity": advisory["severity"],
                "fixed_versions": advisory["fixed_versions"],
                "summary": advisory["summary"],
            }
            for advisory in assessment["top_advisories"][:MAX_ADVISORIES]
        ],
    }


@mcp.tool()
def list_dependencies(manifest_path: str) -> dict:
    """List the pinned packages in a requirements.txt or package-lock.json file.

    Also returns the lines that were skipped because they are not pinned to an
    exact version. Does not check for vulnerabilities.
    """
    packages, skipped = parse_dependency_file(_resolve_manifest(manifest_path))
    return {"packages": packages, "skipped": skipped}


@mcp.tool()
def check_package(ecosystem: str, name: str, version: str, offline: bool = False) -> dict:
    """Check one exact package version for known vulnerabilities on OSV.dev.

    `ecosystem` is "PyPI" or "npm". A status of "not_checked" means no data was
    available, so the package must not be described as safe.
    """
    if ecosystem not in ECOSYSTEMS:
        raise ValueError(f"ecosystem must be one of {ECOSYSTEMS}, got {ecosystem!r}")
    finding = lookup_package(ecosystem, name, version, offline=offline)
    return _compact_package(assess_package_risk(finding))


@mcp.tool()
def triage_manifest(manifest_path: str, offline: bool = False) -> dict:
    """Scan every pinned package in a manifest and rank them by risk.

    Returns the overall risk, the prioritized packages with advisory IDs and
    fixed versions, upgrade commands, and the entries that could not be checked.
    """
    packages, skipped = parse_dependency_file(_resolve_manifest(manifest_path))
    findings = lookup_packages(packages, offline=offline)
    # offline=True here only skips the report LLM: the calling agent is the LLM.
    result = triage_dependencies(findings, skipped=skipped, offline=True)
    return {
        "summary": result["summary"],
        "packages": [_compact_package(item) for item in result["prioritized_findings"]],
        "upgrade_commands": result["upgrade_commands"],
        "skipped": skipped,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio", show_banner=False, log_level="WARNING")

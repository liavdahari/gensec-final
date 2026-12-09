"""Vulnerable Dependency Triage Agent: end-to-end CLI entry point.

Connects `dependency_parser.py` -> `vuln_lookup.py` -> `triage_agent.py` to
parse pinned dependencies, query OSV.dev advisories (with local cache and
offline fallback), synthesize grounded triage reports via Google Gemini or the
deterministic heuristic engine, and export findings in Markdown or JSON.

Usage:
    python final/app.py <requirements.txt | package-lock.json> [options]
"""

import argparse
import json
import sys
from pathlib import Path

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except ImportError:  # pragma: no cover - plain-text terminal fallback
    Console = None
    Panel = None
    Table = None

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from dependency_parser import parse_dependency_file  # noqa: E402
from triage_agent import triage_dependencies  # noqa: E402
from vuln_lookup import lookup_packages  # noqa: E402


def run_triage(manifest_path, offline=False, model_name=None):
    """Execute the full dependency parsing, OSV lookup, and AI triage pipeline."""
    packages, skipped = parse_dependency_file(manifest_path)
    findings = lookup_packages(packages, offline=offline)
    triage = triage_dependencies(
        findings,
        skipped=skipped,
        manifest_path=manifest_path,
        offline=offline,
        model_name=model_name,
    )

    lookup_sources = sorted({item.get("source", "unknown") for item in findings})
    lookup_warnings = sorted({item["warning"] for item in findings if item.get("warning")})

    return {
        **triage,
        "parsed_packages": packages,
        "skipped": skipped,
        "lookup_sources": lookup_sources,
        "lookup_warnings": lookup_warnings,
    }


def format_markdown_document(result):
    """Format the triage result as a standalone citation-backed Markdown report."""
    mode_label = result["mode"] + (f" ({result['model']})" if result.get("model") else "")
    sources_label = ", ".join(result.get("lookup_sources") or []) or "none"
    header = [
        "# Vulnerable Dependency Triage Report",
        "",
        f"- **Manifest:** `{result.get('manifest') or 'unknown'}`",
        f"- **Triage Mode:** `{mode_label}`",
        f"- **Advisory Sources:** `{sources_label}`",
        f"- **Grounding Verified:** `{result['grounding']['grounding_passed']}` "
        f"({len(result['grounding']['cited_ids'])} cited IDs)",
    ]
    if result.get("notice"):
        header.append(f"- **Notice:** {result['notice']}")
    for warn in result.get("lookup_warnings") or []:
        header.append(f"- **Lookup Warning:** {warn}")
    header.extend(["", result["report_markdown"], ""])
    return "\n".join(header)


def _render_terminal_output(result):
    """Display a structured Rich terminal summary and full grounded report."""
    summary = result["summary"]
    mode_label = result["mode"] + (f" ({result['model']})" if result.get("model") else "")
    sources = ", ".join(result.get("lookup_sources") or []) or "none"

    if Console is not None and sys.stdout.isatty():
        console = Console()
        _render_rich(console, result, summary, mode_label, sources)
        return

    # Use Rich cleanly even when piped/captured in non-TTY terminals if available,
    # keeping plain ANSI-free formatting concise and readable.
    if Console is not None:
        console = Console(force_terminal=False, no_color=True, width=120)
        _render_rich(console, result, summary, mode_label, sources)
        return

    print(format_markdown_document(result))


def _render_rich(console, result, summary, mode_label, sources):
    """Render Rich summary panel, prioritized package table, and Markdown report."""
    console.print(
        Panel.fit(
            f"[bold]Manifest:[/bold] {result.get('manifest')}\n"
            f"[bold]Overall Risk:[/bold] {summary['overall_risk']} | "
            f"[bold]Vulnerable:[/bold] {summary['vulnerable_packages']}/{summary['total_packages']} packages | "
            f"[bold]Advisories:[/bold] {summary['total_advisories']} | "
            f"[bold]Not checked:[/bold] {summary['unchecked_packages']} | "
            f"[bold]Skipped:[/bold] {summary['skipped_count']}\n"
            f"[bold]Triage Mode:[/bold] {mode_label} | [bold]OSV Source:[/bold] {sources} | "
            f"[bold]Grounding Passed:[/bold] {result['grounding']['grounding_passed']}",
            title="Vulnerable Dependency Triage Agent",
        )
    )
    if result.get("notice"):
        console.print(f"[yellow]Notice:[/yellow] {result['notice']}")
    for warn in result.get("lookup_warnings") or []:
        console.print(f"[yellow]Lookup Warning:[/yellow] {warn}")

    table = Table(title="Prioritized Findings Summary")
    table.add_column("Priority", style="bold", no_wrap=True)
    table.add_column("Ecosystem", no_wrap=True)
    table.add_column("Package", no_wrap=True)
    table.add_column("Installed", no_wrap=True)
    table.add_column("Advisories", justify="right", no_wrap=True)
    table.add_column("Max CVSS", justify="right", no_wrap=True)
    table.add_column("Recommended Fix", no_wrap=True)

    for item in result["prioritized_findings"]:
        cvss_str = f"{item['max_cvss']:.1f}" if item["max_cvss"] is not None else item["max_severity"]
        no_fix_labels = {"not_vulnerable": "None (not vulnerable)", "not_checked": "Not checked"}
        fix_str = item["recommended_version"] or no_fix_labels.get(item["upgrade_status"], "No fix in OSV")
        table.add_row(
            item["priority"],
            item["ecosystem"],
            item["name"],
            item["version"],
            str(item["advisory_count"]),
            cvss_str,
            fix_str,
        )
    console.print(table)
    console.print()
    console.print(result["report_markdown"])


def _resolve_output_format(requested_format, out_path):
    """Choose output format explicitly or infer from `--out` extension."""
    if requested_format:
        return requested_format
    if out_path:
        suffix = Path(out_path).suffix.lower()
        if suffix == ".json":
            return "json"
        if suffix in (".md", ".markdown"):
            return "markdown"
        return "markdown"
    return "terminal"


def _build_arg_parser():
    parser = argparse.ArgumentParser(
        description="Vulnerable Dependency Triage Agent CLI (PyPI & npm)."
    )
    parser.add_argument("manifest", help="Path to requirements.txt or package-lock.json")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use local OSV cache/fallback and deterministic offline heuristic triage",
    )
    parser.add_argument(
        "--format",
        choices=("terminal", "markdown", "json"),
        default=None,
        help="Output format (default: terminal, or inferred from --out extension)",
    )
    parser.add_argument(
        "--out",
        metavar="PATH",
        help="Write Markdown or JSON triage report to PATH",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Gemini model name for live synthesis (auto-selected per API key or Vertex AI ADC if omitted)",
    )
    return parser


def main(argv=None):
    """Run the Vulnerable Dependency Triage Agent CLI."""
    args = _build_arg_parser().parse_args(argv)
    try:
        result = run_triage(args.manifest, offline=args.offline, model_name=args.model)
    except (OSError, ValueError) as exc:
        sys.exit(f"Error: {exc}")

    output_format = _resolve_output_format(args.format, args.out)
    if output_format == "json":
        rendered = json.dumps(result, indent=2) + "\n"
    elif output_format == "markdown":
        rendered = format_markdown_document(result)
    else:
        rendered = None

    if args.out:
        out_file = Path(args.out)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        export_text = rendered if rendered is not None else format_markdown_document(result)
        out_file.write_text(export_text, encoding="utf-8")
        print(f"Exported {output_format} triage report to {out_file}")
        if output_format == "terminal":
            _render_terminal_output(result)
        return

    if output_format == "terminal":
        _render_terminal_output(result)
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()

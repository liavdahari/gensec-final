"""AI-powered vulnerability triage and remediation reasoning engine.

Strictly grounds reasoning in parsed manifest metadata and OSV/CVE records:
every claim cites retrieved `[OSV/CVE/GHSA ID]` tags and only recommends
fixed versions present in advisory data. Supports live Google Gemini synthesis
via `GEMINI_API_KEY` (loaded from `.env`, never hardcoded) or Google Cloud
Vertex AI Application Default Credentials (ADC), and automatically falls back
to a deterministic offline heuristic engine when unavailable.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional runtime convenience
    load_dotenv = None

try:
    from google import genai
    from google.genai import types
except ImportError:  # pragma: no cover - offline fallback still works
    genai = None
    types = None

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
DEFAULT_VERTEX_MODEL = os.environ.get("GOOGLE_MODEL") or os.environ.get("VERTEX_GEMINI_MODEL") or "gemini-3.5-flash-lite"
DEFAULT_VERTEX_PROJECT = "gensec-liav-dahari"
DEFAULT_VERTEX_LOCATION = "global"

# "Unknown" means no advisory data could be checked, which is not the same as safe.
PRIORITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4, "None": 5}
SEVERITY_TO_PRIORITY = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "NONE": "None",
    "UNKNOWN": "Low",
}

# Impact patterns used for risk escalation beyond raw CVSS scores.
IMPACT_PATTERNS = [
    (
        "RCE / Code Execution",
        re.compile(
            r"\b(rce|remote code execution|code execution|arbitrary code|code injection|command injection|os command|unsandboxed python|arbitrary file write)\b",
            re.I,
        ),
    ),
    ("Prototype Pollution", re.compile(r"\bprototype pollution\b", re.I)),
    (
        "Deserialization",
        re.compile(r"\b(deserializ\w*|full_load|yaml\.load|unsafe load|pickle)\b", re.I),
    ),
    (
        "Credential / Data Exposure",
        re.compile(
            r"\b(credentials? leak|authorization header|source code exposure|path traversal|arbitrary file read|idor|bola)\b",
            re.I,
        ),
    ),
    ("Denial of Service", re.compile(r"\b(denial of service|redos|\bdos\b)\b", re.I)),
]

ADVISORY_ID_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d+)\b",
    re.I,
)

SYSTEM_INSTRUCTION = (
    "You are a Defensive Security Dependency Triage Agent. Produce a concise, "
    "accurate remediation advisory grounded STRICTLY in the provided manifest "
    "and OSV vulnerability records.\n\n"
    "ANTI-HALLUCINATION GUARDRAILS:\n"
    "1. Cite exact advisory identifiers in brackets, e.g., [CVE-2020-1747] or [GHSA-6757-jp84-gxfx]. "
    "NEVER cite any CVE, GHSA, or PYSEC ID not listed in allowed_advisory_ids.\n"
    "2. ONLY recommend fixed versions listed in each package's allowed_fixed_versions "
    "(preferring its recommended_version). If a package has unfixed advisories or no fix "
    "available, state that explicitly instead of inventing a version.\n"
    "3. Format your response with these exact four Markdown headings:\n"
    "   ## 1. Executive Risk Summary\n"
    "   ## 2. Prioritized Package Findings\n"
    "   ## 3. Recommended Safe Upgrade Commands\n"
    "   ## 4. Skipped/Unpinned Package Warnings\n"
    "4. A package with priority Unknown was never checked. Never call it safe or clean.\n"
)


def _parse_version_key(version):
    """Build a comparable tuple for PEP 440 / semver strings using stdlib only."""
    cleaned = re.split(r"[+]", str(version).strip(), maxsplit=1)[0]
    match = re.match(
        r"^([0-9]+(?:\.[0-9]+)*)(?:[._-]?(alpha|a|beta|b|rc|dev|canary)[._-]?([0-9]*))?",
        cleaned,
        re.I,
    )
    if not match:
        return ((0,), 0, cleaned.lower(), 0)
    nums = tuple(int(part) for part in match.group(1).split("."))
    if match.group(2):
        return (nums, 0, match.group(2).lower(), int(match.group(3) or 0))
    return (nums, 1, "", 0)


def _is_prerelease(version):
    """Return True if a version string contains a pre-release tag."""
    return bool(re.search(r"(?:^|[0-9._-])(alpha|a|beta|b|rc|dev|canary)", str(version), re.I))


def _select_safe_upgrade(current_version, vulnerabilities):
    """Select the highest verified fixed version above `current_version`."""
    cur_key = _parse_version_key(current_version)
    candidates = []
    unfixed_ids = []

    for adv in vulnerabilities:
        fixed_list = [str(v) for v in (adv.get("fixed_versions") or []) if v]
        if not fixed_list:
            unfixed_ids.append(adv.get("osv_id", ""))
            continue
        for ver in fixed_list:
            if _parse_version_key(ver) > cur_key:
                candidates.append(ver)

    unique_candidates = sorted(set(candidates), key=_parse_version_key)
    stable_candidates = [v for v in unique_candidates if not _is_prerelease(v)]
    pool = stable_candidates or unique_candidates
    recommended = pool[-1] if pool else None

    if not vulnerabilities:
        upgrade_status = "not_vulnerable"
    elif recommended and unfixed_ids:
        upgrade_status = "partial_fix_available"
    elif recommended:
        upgrade_status = "full_fix_available"
    else:
        upgrade_status = "no_fix_available"

    return recommended, unique_candidates, [i for i in unfixed_ids if i], upgrade_status


def _detect_impacts(vulnerabilities):
    """Identify high-impact exploit classes across a package's advisories."""
    found = []
    combined_text = " ".join(adv.get("summary") or "" for adv in vulnerabilities)
    for label, pattern in IMPACT_PATTERNS:
        if pattern.search(combined_text):
            found.append(label)
    return found


def _escalate_priority(priority):
    """Raise priority by one tier up to Critical."""
    ladder = ["Low", "Medium", "High", "Critical"]
    if priority not in ladder:
        return priority
    idx = ladder.index(priority)
    return ladder[min(idx + 1, len(ladder) - 1)]


def assess_package_risk(finding):
    """Compute risk priority and grounded upgrade metadata for one package."""
    eco = finding["ecosystem"]
    name = finding["name"]
    version = finding["version"]
    vulns = finding.get("vulnerabilities") or []

    if not vulns:
        # No advisories only means "clean" if a data source actually answered.
        unchecked = finding.get("source") == "unavailable"
        return {
            "ecosystem": eco,
            "name": name,
            "version": version,
            "priority": "Unknown" if unchecked else "None",
            "max_cvss": None,
            "max_severity": "UNKNOWN" if unchecked else "NONE",
            "advisory_count": 0,
            "impact_flags": [],
            "recommended_version": None,
            "allowed_fixed_versions": [],
            "unfixed_advisories": [],
            "upgrade_status": "not_checked" if unchecked else "not_vulnerable",
            "risk_rationale": (
                "No advisory data available; this version was not checked."
                if unchecked
                else "No known OSV advisories for this pinned version."
            ),
            "top_advisories": [],
            "all_advisory_ids": [],
        }

    cvss_scores = [v["cvss_score"] for v in vulns if v.get("cvss_score") is not None]
    max_cvss = max(cvss_scores) if cvss_scores else None

    # First entry is highest severity because lookup_packages pre-sorts advisories.
    top_sev = vulns[0].get("severity") or "UNKNOWN"
    priority = SEVERITY_TO_PRIORITY.get(top_sev, "Low")
    if max_cvss is not None:
        if max_cvss >= 9.0:
            priority = "Critical"
        elif max_cvss >= 7.0 and PRIORITY_ORDER[priority] > PRIORITY_ORDER["High"]:
            priority = "High"
        elif max_cvss >= 4.0 and PRIORITY_ORDER[priority] > PRIORITY_ORDER["Medium"]:
            priority = "Medium"

    impacts = _detect_impacts(vulns)
    high_impact = any(
        flag in impacts for flag in ("RCE / Code Execution", "Prototype Pollution", "Deserialization")
    )
    recommended, allowed_fixes, unfixed_ids, upgrade_status = _select_safe_upgrade(version, vulns)

    reasons = []
    if max_cvss is not None:
        reasons.append(f"max CVSS {max_cvss:.1f} ({top_sev})")
    else:
        reasons.append(f"severity {top_sev}")

    # Escalate Medium/Low findings with severe exploit classes or missing fixes.
    if high_impact and priority in ("Low", "Medium"):
        priority = _escalate_priority(priority)
        reasons.append("escalated for RCE/prototype-pollution/deserialization impact")
    elif impacts:
        reasons.append(", ".join(impacts[:2]))

    if upgrade_status == "no_fix_available":
        if priority in ("Low", "Medium", "High"):
            priority = _escalate_priority(priority)
        reasons.append("escalated because no fixed version is published")
    elif upgrade_status == "partial_fix_available":
        reasons.append(f"upgrade to {recommended} mitigates patched advisories ({len(unfixed_ids)} unfixed in OSV)")
    elif recommended:
        reasons.append(f"safe upgrade path to {recommended} available")

    all_ids = sorted(
        {
            aid
            for adv in vulns
            for aid in ([adv.get("osv_id")] + list(adv.get("cve_ids") or []) + list(adv.get("ghsa_ids") or []))
            if aid
        }
    )

    return {
        "ecosystem": eco,
        "name": name,
        "version": version,
        "priority": priority,
        "max_cvss": max_cvss,
        "max_severity": top_sev,
        "advisory_count": len(vulns),
        "impact_flags": impacts,
        "recommended_version": recommended,
        "allowed_fixed_versions": allowed_fixes,
        "unfixed_advisories": unfixed_ids,
        "upgrade_status": upgrade_status,
        "risk_rationale": "; ".join(reasons),
        "top_advisories": vulns[:6],
        "all_advisory_ids": all_ids,
    }


def _build_upgrade_commands(prioritized_findings):
    """Build deterministic pip/npm upgrade commands using verified fixed versions."""
    pypi_targets = [
        f"{item['name']}=={item['recommended_version']}"
        for item in prioritized_findings
        if item["ecosystem"] == "PyPI" and item["recommended_version"]
    ]
    npm_targets = [
        f"{item['name']}@{item['recommended_version']}"
        for item in prioritized_findings
        if item["ecosystem"] == "npm" and item["recommended_version"]
    ]
    commands = []
    if pypi_targets:
        quoted = " ".join(f'"{spec}"' for spec in pypi_targets)
        commands.append({"ecosystem": "PyPI", "command": f"pip install --upgrade {quoted}"})
    if npm_targets:
        quoted = " ".join(npm_targets)
        commands.append({"ecosystem": "npm", "command": f"npm install {quoted}"})
    return commands


def _build_skipped_warnings(skipped):
    """Turn unpinned/unparsed manifest lines into actionable audit warnings."""
    warnings = []
    for entry in skipped or []:
        warnings.append(
            {
                "entry": entry,
                "warning": (
                    f"`{entry}` is not pinned with an exact `==` version; "
                    "pin to an exact tested release so OSV vulnerability checks can verify it."
                ),
            }
        )
    return warnings


def _collect_allowed_ids(findings):
    """Return lowercase-normalized lookup map `{id.lower(): id}` of valid IDs."""
    allowed = {}
    for item in findings:
        for adv in item.get("vulnerabilities") or []:
            for aid in [adv.get("osv_id")] + list(adv.get("cve_ids") or []) + list(adv.get("ghsa_ids") or []):
                if aid:
                    allowed[aid.lower()] = aid
    return allowed


def validate_grounding(report_text, findings, prioritized_findings):
    """Verify cited advisory IDs and upgrade command versions against retrieved data."""
    allowed_ids = _collect_allowed_ids(findings)
    found_ids = ADVISORY_ID_RE.findall(report_text or "")
    cited_ids = sorted({allowed_ids.get(tok.lower(), tok.upper()) for tok in found_ids if tok.lower() in allowed_ids})
    unverified_ids = sorted({tok for tok in found_ids if tok.lower() not in allowed_ids})

    # Verify any `pkg==ver` or `pkg@ver` upgrade specs inside report match retrieved data.
    allowed_versions_by_pkg = {}
    for item in prioritized_findings:
        key = item["name"].lower()
        allowed_versions_by_pkg[key] = set(item["allowed_fixed_versions"]) | {item["version"]}

    unverified_versions = []
    for match in re.finditer(r"([A-Za-z0-9._-]+)(?:==|@)([0-9][A-Za-z0-9.+_-]*)", report_text or ""):
        pkg_name, ver = match.group(1).lower(), match.group(2)
        if pkg_name in allowed_versions_by_pkg and ver not in allowed_versions_by_pkg[pkg_name]:
            unverified_versions.append(f"{match.group(1)}@{ver}")

    passed = not unverified_ids and not unverified_versions and (not allowed_ids or bool(cited_ids))
    return {
        "cited_ids": cited_ids,
        "unverified_ids": unverified_ids,
        "unverified_versions": sorted(set(unverified_versions)),
        "grounding_passed": passed,
    }


def _format_advisory_tag(adv):
    """Format `[OSV_ID / CVE_ID]` citation string from an advisory dict."""
    tags = [adv["osv_id"]] + list(adv.get("cve_ids") or [])
    return "[" + ", ".join(tags[:2]) + "]"


def render_offline_report(summary, prioritized_findings, upgrade_commands, skipped_warnings):
    """Render deterministic, citation-grounded 4-section Markdown triage report."""
    counts = summary["priority_counts"]
    lines = [
        "## 1. Executive Risk Summary",
        (
            f"- **Overall Manifest Risk:** **{summary['overall_risk']}** "
            f"({summary['vulnerable_packages']}/{summary['total_packages']} pinned packages affected, "
            f"{summary['total_advisories']} total OSV advisories, "
            f"{summary['skipped_count']} unpinned/skipped entries, "
            f"{summary['unchecked_packages']} pinned packages not checked)."
        ),
        (
            f"- **Priority Breakdown:** Critical: {counts['Critical']}, High: {counts['High']}, "
            f"Medium: {counts['Medium']}, Low: {counts['Low']}."
        ),
        "",
        "## 2. Prioritized Package Findings",
    ]

    if not prioritized_findings:
        lines.append("- No pinned packages were found in the manifest.")
    for item in prioritized_findings:
        if item["upgrade_status"] == "not_checked":
            lines.append(
                f"- **Unknown — `{item['ecosystem']}:{item['name']}=={item['version']}`**: {item['risk_rationale']}"
            )
            continue
        if item["advisory_count"] == 0:
            lines.append(f"- **None — `{item['ecosystem']}:{item['name']}=={item['version']}`**: No known OSV advisories.")
            continue
        fix_note = (
            f"Upgrade to `{item['recommended_version']}`"
            if item["recommended_version"]
            else "No fixed version published in OSV (apply compensating controls)"
        )
        lines.append(
            f"- **{item['priority']} — `{item['ecosystem']}:{item['name']}@{item['version']}`** "
            f"({item['advisory_count']} advisories; {item['risk_rationale']}). **{fix_note}.**"
        )
        for adv in item["top_advisories"][:4]:
            tag = _format_advisory_tag(adv)
            cvss = f"CVSS {adv['cvss_score']:.1f}" if adv.get("cvss_score") is not None else adv.get("severity", "UNKNOWN")
            fixed = ", ".join(adv.get("fixed_versions") or []) or "none listed"
            lines.append(f"  - {tag} ({adv['severity']} / {cvss}, fix: `{fixed}`): {adv['summary']}")
        if item["unfixed_advisories"]:
            unfixed_tags = ", ".join(f"[{uid}]" for uid in item["unfixed_advisories"][:3])
            lines.append(f"  - **Unfixed Advisory Notice:** {unfixed_tags} currently list no `fixed` version in OSV.")

    lines.extend(["", "## 3. Recommended Safe Upgrade Commands"])
    if upgrade_commands:
        for cmd in upgrade_commands:
            lines.append(f"- **{cmd['ecosystem']}:**")
            lines.append("  ```bash")
            lines.append(f"  {cmd['command']}")
            lines.append("  ```")
    else:
        lines.append("- No automated upgrade commands available (no verified fixed versions found).")

    lines.extend(["", "## 4. Skipped/Unpinned Package Warnings"])
    if skipped_warnings:
        for item in skipped_warnings:
            lines.append(f"- **Warning (`{item['entry']}`):** {item['warning']}")
    else:
        lines.append("- None — all dependency lines in the manifest were pinned to exact versions.")

    return "\n".join(lines)


def _load_dotenv_files():
    """Load optional `.env` files without overriding existing shell env vars."""
    if load_dotenv is not None:
        load_dotenv(BASE_DIR / ".env", override=False)
        load_dotenv(BASE_DIR.parent / ".env", override=False)


def _load_api_key():
    """Load `GEMINI_API_KEY` or `GOOGLE_API_KEY` from `.env` or the environment."""
    _load_dotenv_files()
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or ""
    return key.strip() or None


def _vertex_requested():
    """Return True if `GOOGLE_GENAI_USE_VERTEXAI` asks for Vertex AI."""
    return os.environ.get("GOOGLE_GENAI_USE_VERTEXAI", "").strip().lower() in ("1", "true", "yes")


def load_gemini_credentials():
    """Return `(api_key, vertex_config)`; at most one of the two is set.

    An API key wins unless `GOOGLE_GENAI_USE_VERTEXAI` asks for Vertex AI.
    """
    _load_dotenv_files()
    if _vertex_requested():
        vertex_cfg = _load_vertex_config()
        return (None, vertex_cfg) if vertex_cfg else (_load_api_key(), None)
    api_key = _load_api_key()
    return (api_key, None) if api_key else (None, _load_vertex_config())


def _read_gcloud_default_project(gcloud_dir):
    """Read `[core] project` from gcloud's default config file if present."""
    cfg_path = Path(gcloud_dir) / "configurations" / "config_default"
    if not cfg_path.is_file():
        return None
    try:
        for line in cfg_path.read_text(encoding="utf-8").splitlines():
            match = re.match(r"^\s*project\s*=\s*(\S+)\s*$", line)
            if match:
                return match.group(1)
    except OSError:
        pass
    return None


def _load_vertex_config():
    """Load Vertex AI ADC credentials, project, and location when configured.

    Avoids slow GCE metadata server probes on non-GCP machines by checking for
    local ADC credential files or explicit `GOOGLE_GENAI_USE_VERTEXAI` first.
    """
    _load_dotenv_files()
    creds_env = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    gcloud_dir = Path(os.environ.get("CLOUDSDK_CONFIG") or (Path.home() / ".config" / "gcloud"))
    adc_file = gcloud_dir / "application_default_credentials.json"
    has_local_adc = (bool(creds_env) and Path(creds_env).is_file()) or adc_file.is_file()

    if not _vertex_requested() and not has_local_adc:
        return None

    try:
        import google.auth
    except ImportError:
        return None

    try:
        creds, detected_project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
    except Exception:
        return None

    project = (
        os.environ.get("GOOGLE_CLOUD_PROJECT")
        or os.environ.get("GCLOUD_PROJECT")
        or os.environ.get("VERTEXAI_PROJECT")
        or detected_project
        or _read_gcloud_default_project(gcloud_dir)
        or DEFAULT_VERTEX_PROJECT
    ).strip()
    location = (
        os.environ.get("GOOGLE_CLOUD_LOCATION")
        or os.environ.get("VERTEXAI_LOCATION")
        or DEFAULT_VERTEX_LOCATION
    ).strip()
    return {"credentials": creds, "project": project, "location": location}


def _build_gemini_prompt(manifest_path, summary, prioritized_findings, upgrade_commands, skipped_warnings, findings):
    """Serialize compact grounded evidence into a structured Gemini prompt."""
    allowed_ids = sorted(_collect_allowed_ids(findings).values())
    grounded_payload = {
        "manifest": str(manifest_path) if manifest_path else "inline",
        "summary": summary,
        "allowed_advisory_ids": allowed_ids,
        "packages": [
            {
                "ecosystem": item["ecosystem"],
                "name": item["name"],
                "current_version": item["version"],
                "priority": item["priority"],
                "max_cvss": item["max_cvss"],
                "impact_flags": item["impact_flags"],
                "recommended_version": item["recommended_version"],
                "allowed_fixed_versions": item["allowed_fixed_versions"],
                "unfixed_advisories": item["unfixed_advisories"],
                "top_advisories": [
                    {
                        "osv_id": a["osv_id"],
                        "cve_ids": a["cve_ids"],
                        "ghsa_ids": a["ghsa_ids"],
                        "severity": a["severity"],
                        "cvss_score": a["cvss_score"],
                        "fixed_versions": a["fixed_versions"],
                        "summary": a["summary"],
                    }
                    for a in item["top_advisories"]
                ],
            }
            for item in prioritized_findings
        ],
        "verified_upgrade_commands": upgrade_commands,
        "skipped_warnings": skipped_warnings,
    }
    return (
        "Synthesize the vulnerability triage report from the following grounded JSON evidence.\n"
        "Use ONLY the advisory IDs in `allowed_advisory_ids` and ONLY versions in "
        "`allowed_fixed_versions` / `verified_upgrade_commands`.\n\n"
        f"```json\n{json.dumps(grounded_payload, indent=2)}\n```"
    )


def triage_dependencies(
    findings,
    skipped=None,
    manifest_path=None,
    offline=False,
    api_key=None,
    model_name=None,
):
    """Analyze OSV findings and produce a grounded, prioritized triage report."""
    assessed = [assess_package_risk(item) for item in findings]
    assessed.sort(
        key=lambda p: (
            PRIORITY_ORDER[p["priority"]],
            -(p["max_cvss"] if p["max_cvss"] is not None else -1.0),
            -p["advisory_count"],
            p["name"].lower(),
        )
    )

    priority_counts = {level: 0 for level in PRIORITY_ORDER}
    for item in assessed:
        priority_counts[item["priority"]] = priority_counts.get(item["priority"], 0) + 1

    overall_risk = "None"
    for level in ("Critical", "High", "Medium", "Low", "Unknown"):
        if priority_counts[level] > 0:
            overall_risk = level
            break
    # Unpinned lines were never checked, so the manifest cannot be called clean.
    if overall_risk == "None" and skipped:
        overall_risk = "Unknown"

    summary = {
        "total_packages": len(assessed),
        "vulnerable_packages": sum(1 for p in assessed if p["advisory_count"] > 0),
        "unchecked_packages": priority_counts["Unknown"],
        "skipped_count": len(skipped or []),
        "total_advisories": sum(p["advisory_count"] for p in assessed),
        "priority_counts": priority_counts,
        "overall_risk": overall_risk,
    }
    upgrade_commands = _build_upgrade_commands(assessed)
    skipped_warnings = _build_skipped_warnings(skipped)

    effective_key = None
    vertex_cfg = None
    if not offline:
        if api_key:
            effective_key = api_key.strip()
        else:
            effective_key, vertex_cfg = load_gemini_credentials()

    mode = "offline_heuristic"
    used_model = None
    notice = None
    report_markdown = None

    if offline:
        notice = "Offline mode enabled; executed deterministic heuristic triage engine."
    elif not effective_key and vertex_cfg is None:
        notice = (
            "Neither GEMINI_API_KEY nor Google Cloud ADC credentials configured; "
            "fell back to deterministic offline heuristic engine."
        )
    elif genai is None or types is None:
        notice = "google-genai package unavailable; fell back to deterministic offline heuristic engine."
    else:
        prompt = _build_gemini_prompt(
            manifest_path, summary, assessed, upgrade_commands, skipped_warnings, findings
        )
        if vertex_cfg is not None:
            selected_model = (
                model_name
                or os.environ.get("GOOGLE_MODEL")
                or os.environ.get("GEMINI_MODEL")
                or DEFAULT_VERTEX_MODEL
            )
            client_kwargs = {
                "vertexai": True,
                "credentials": vertex_cfg["credentials"],
                "project": vertex_cfg["project"],
                "location": vertex_cfg["location"],
                "http_options": types.HttpOptions(timeout=30000),
            }
            target_mode = "vertexai"
        else:
            selected_model = (
                model_name
                or os.environ.get("GOOGLE_MODEL")
                or os.environ.get("GEMINI_MODEL")
                or DEFAULT_GEMINI_MODEL
            )
            client_kwargs = {
                "api_key": effective_key,
                "http_options": types.HttpOptions(timeout=30000),
            }
            target_mode = "gemini"

        try:
            client = genai.Client(**client_kwargs)
            response = client.models.generate_content(
                model=selected_model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.1,
                    system_instruction=SYSTEM_INSTRUCTION,
                    automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
                ),
            )
            candidate_text = (getattr(response, "text", None) or "").strip()
            if not candidate_text:
                raise ValueError("Empty response from Gemini model")

            grounding = validate_grounding(candidate_text, findings, assessed)
            if not grounding["grounding_passed"]:
                raise ValueError(
                    f"Grounding check failed (unverified IDs={grounding['unverified_ids']}, "
                    f"versions={grounding['unverified_versions']})"
                )

            # State unchecked packages ourselves instead of relying on the model.
            unchecked = [f"`{p['name']}=={p['version']}`" for p in assessed if p["priority"] == "Unknown"]
            if unchecked:
                candidate_text = f"**Not checked (no advisory data):** {', '.join(unchecked)}\n\n{candidate_text}"
            report_markdown = candidate_text
            mode = target_mode
            used_model = selected_model
        except Exception as exc:
            notice = f"Gemini synthesis unavailable ({str(exc)[:120]}); fell back to offline heuristic engine."

    if report_markdown is None:
        report_markdown = render_offline_report(summary, assessed, upgrade_commands, skipped_warnings)
        grounding = validate_grounding(report_markdown, findings, assessed)

    return {
        "manifest": str(manifest_path) if manifest_path else None,
        "mode": mode,
        "model": used_model,
        "notice": notice,
        "summary": summary,
        "prioritized_findings": assessed,
        "upgrade_commands": upgrade_commands,
        "skipped_warnings": skipped_warnings,
        "grounding": grounding,
        "report_markdown": report_markdown,
    }


def _build_arg_parser():
    parser = argparse.ArgumentParser(description="Run AI vulnerability triage on a dependency manifest.")
    parser.add_argument("manifest", help="Path to requirements.txt or package-lock.json")
    parser.add_argument("--offline", action="store_true", help="Use offline OSV cache and deterministic heuristic triage")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit full structured JSON output")
    parser.add_argument(
        "--model",
        default=None,
        help="Gemini model name (default: GOOGLE_MODEL or gemini-3.5-flash-lite)",
    )
    return parser


def main(argv=None):
    """CLI entry point for standalone Step 3 triage verification."""
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))
    from dependency_parser import parse_dependency_file
    from vuln_lookup import lookup_packages

    args = _build_arg_parser().parse_args(argv)
    try:
        packages, skipped = parse_dependency_file(args.manifest)
    except (OSError, ValueError) as exc:
        sys.exit(f"Error: {exc}")

    findings = lookup_packages(packages, offline=args.offline)
    result = triage_dependencies(
        findings,
        skipped=skipped,
        manifest_path=args.manifest,
        offline=args.offline,
        model_name=args.model,
    )
    if args.as_json:
        print(json.dumps(result, indent=2))
        return

    print(f"[Mode: {result['mode']}" + (f" ({result['model']})" if result["model"] else "") + "]")
    if result["notice"]:
        print(f"Notice: {result['notice']}")
    print()
    print(result["report_markdown"])


if __name__ == "__main__":
    main()

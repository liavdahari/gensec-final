"""Vulnerability lookup engine backed by the OSV.dev API and local cache.

Queries OSV.dev (`/v1/querybatch` and `/v1/vulns/{id}`) for pinned PyPI and npm
packages, extracts advisory identifiers (OSV, CVE, GHSA), severity and CVSS
scores, affected ranges, and fixed versions, and falls back deterministically to
a local JSON cache and bundled offline dataset when the network is unavailable.
"""

import argparse
import concurrent.futures
import json
import math
import re
import sys
import time
from pathlib import Path

import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

DEFAULT_TIMEOUT = 10
BATCH_CHUNK_SIZE = 500
CACHE_TTL_SECONDS = 24 * 60 * 60

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CACHE_PATH = BASE_DIR / ".cache" / "osv_cache.json"
FALLBACK_DATA_PATH = BASE_DIR / "data" / "osv_fallback.json"

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "NONE": 4,
    "UNKNOWN": 5,
}

# CVSS v3.0 / v3.1 metric weights per FIRST specification.
_CVSS3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS3_AC = {"L": 0.77, "H": 0.44}
_CVSS3_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS3_UI = {"N": 0.85, "R": 0.62}
_CVSS3_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _canonical_name(ecosystem, name):
    """Normalize package names for matching (PEP 503 for PyPI, lowercase for npm)."""
    cleaned = (name or "").strip()
    if (ecosystem or "").strip().lower() == "pypi":
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    return cleaned.lower()


def _package_key(ecosystem, name, version):
    """Build a canonical cache lookup key for an ecosystem/name/version tuple."""
    return f"{ecosystem}:{_canonical_name(ecosystem, name)}@{version}"


def normalize_package(package):
    """Convert a dependency dict or 3-tuple into `(ecosystem, name, version)`."""
    if isinstance(package, dict):
        eco = package.get("ecosystem")
        name = package.get("name")
        version = package.get("version")
    elif isinstance(package, (tuple, list)) and len(package) == 3:
        eco, name, version = package
    else:
        raise ValueError(f"Expected package dict or (ecosystem, name, version) tuple, got {package!r}")

    if not eco or not name or not version:
        raise ValueError(f"Package entry is missing ecosystem, name, or version: {package!r}")
    return str(eco).strip(), str(name).strip(), str(version).strip()


def compute_cvss3_score(vector):
    """Compute the base score (0.0-10.0) from a CVSS v3.0/v3.1 vector string."""
    if not isinstance(vector, str) or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None

    metrics = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            key, val = part.split(":", 1)
            metrics[key] = val

    try:
        av = _CVSS3_AV[metrics["AV"]]
        ac = _CVSS3_AC[metrics["AC"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        pr_table = _CVSS3_PR_CHANGED if scope == "C" else _CVSS3_PR_UNCHANGED
        pr = pr_table[metrics["PR"]]
        ui = _CVSS3_UI[metrics["UI"]]
        c = _CVSS3_CIA[metrics["C"]]
        i = _CVSS3_CIA[metrics["I"]]
        a = _CVSS3_CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0:
        return 0.0
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    # FIRST CVSS v3.1 Roundup function using 1e5 integer precision.
    scaled = int(round(raw * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def score_to_severity(score):
    """Map a numeric CVSS score to a qualitative severity label."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _extract_severity(raw_vuln):
    """Extract `(severity_label, cvss_score, cvss_vector)` from an OSV record."""
    cvss_score = None
    cvss_vector = None

    for entry in raw_vuln.get("severity") or []:
        raw_score = entry.get("score")
        if not raw_score:
            continue
        if isinstance(raw_score, (int, float)):
            cvss_score = float(raw_score)
            break
        score_str = str(raw_score).strip()
        if cvss_vector is None:
            cvss_vector = score_str
        parsed = compute_cvss3_score(score_str)
        if parsed is not None:
            cvss_score = parsed
            cvss_vector = score_str
            break
        try:
            cvss_score = float(score_str)
            break
        except ValueError:
            continue

    db_sev = ((raw_vuln.get("database_specific") or {}).get("severity") or "").upper()
    if db_sev == "MODERATE":
        db_sev = "MEDIUM"

    if cvss_score is not None:
        label = score_to_severity(cvss_score)
    elif db_sev in SEVERITY_ORDER:
        label = db_sev
    else:
        label = "UNKNOWN"
    return label, cvss_score, cvss_vector


def _extract_summary(raw_vuln):
    """Return the advisory summary, falling back to a concise snippet of details."""
    summary = " ".join((raw_vuln.get("summary") or "").split())
    if summary:
        return summary
    details = " ".join((raw_vuln.get("details") or "").split())
    if not details:
        return "No advisory summary available."
    return details[:197].rstrip() + "..." if len(details) > 200 else details


def _format_affected(raw_vuln, ecosystem=None, package_name=None):
    """Extract affected version ranges and fixed versions for the target package."""
    target_eco = (ecosystem or "").strip().lower()
    target_name = _canonical_name(ecosystem, package_name) if package_name else ""

    ranges_out = []
    fixed_versions = []
    seen_ranges = set()
    seen_fixed = set()

    for aff in raw_vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if target_eco and target_name:
            aff_eco = (pkg.get("ecosystem") or "").strip().lower()
            aff_name = _canonical_name(aff_eco, pkg.get("name") or "")
            if aff_eco != target_eco or aff_name != target_name:
                continue

        # Ignore GIT ranges so commit hashes do not pollute package version lists.
        for rng in aff.get("ranges") or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            introduced = None
            closed = False
            for event in rng.get("events") or []:
                if "introduced" in event:
                    introduced = str(event["introduced"])
                    closed = False
                elif "fixed" in event:
                    fixed = str(event["fixed"])
                    if fixed not in seen_fixed:
                        seen_fixed.add(fixed)
                        fixed_versions.append(fixed)
                    bounds = f"<{fixed}" if introduced in (None, "0") else f">={introduced}, <{fixed}"
                    if bounds not in seen_ranges:
                        seen_ranges.add(bounds)
                        ranges_out.append(bounds)
                    closed = True
                elif "last_affected" in event:
                    last_aff = str(event["last_affected"])
                    bounds = f"<={last_aff}" if introduced in (None, "0") else f">={introduced}, <={last_aff}"
                    if bounds not in seen_ranges:
                        seen_ranges.add(bounds)
                        ranges_out.append(bounds)
                    closed = True
            if introduced is not None and not closed:
                bounds = f">={introduced} (unfixed)"
                if bounds not in seen_ranges:
                    seen_ranges.add(bounds)
                    ranges_out.append(bounds)

        if not ranges_out and aff.get("versions"):
            versions = [str(v) for v in aff["versions"]]
            label = versions[0] if len(versions) == 1 else f"{versions[0]} .. {versions[-1]} ({len(versions)} versions)"
            if label not in seen_ranges:
                seen_ranges.add(label)
                ranges_out.append(label)

    return ranges_out, fixed_versions


def extract_advisory(raw_vuln, ecosystem=None, package_name=None):
    """Normalize a raw OSV vulnerability object into structured triage fields."""
    osv_id = str(raw_vuln.get("id") or "")
    all_ids = [osv_id] + [str(a) for a in (raw_vuln.get("aliases") or []) if a]
    cve_ids = sorted({i for i in all_ids if i.startswith("CVE-")})
    ghsa_ids = sorted({i for i in all_ids if i.startswith("GHSA-")})
    aliases = sorted({i for i in all_ids if i and i != osv_id})

    severity, cvss_score, cvss_vector = _extract_severity(raw_vuln)
    affected_ranges, fixed_versions = _format_affected(raw_vuln, ecosystem, package_name)

    refs = [str(r["url"]) for r in (raw_vuln.get("references") or []) if isinstance(r, dict) and r.get("url")]
    if not refs and osv_id:
        refs = [f"https://osv.dev/vulnerability/{osv_id}"]

    return {
        "osv_id": osv_id,
        "cve_ids": cve_ids,
        "ghsa_ids": ghsa_ids,
        "aliases": aliases,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "summary": _extract_summary(raw_vuln),
        "affected_ranges": affected_ranges,
        "fixed_versions": fixed_versions,
        "references": refs[:3],
    }


def load_json_store(path):
    """Read a JSON cache/fallback file, returning an empty store on error."""
    empty = {"packages": {}, "vulns": {}}
    if not path:
        return empty
    file_path = Path(path)
    if not file_path.exists():
        return empty
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {
                "packages": dict(data.get("packages") or {}),
                "vulns": dict(data.get("vulns") or {}),
            }
    except (OSError, ValueError):
        pass
    return empty


def save_json_store(path, store):
    """Persist the local advisory cache safely without failing on read-only paths."""
    if not path:
        return
    file_path = Path(path)
    try:
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(json.dumps(store, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def _get_cached_vuln_ids(store, pkg_key, ttl_seconds=None):
    """Return cached vulnerability IDs for `pkg_key`, honoring optional TTL."""
    entry = (store.get("packages") or {}).get(pkg_key)
    if entry is None:
        return None
    if isinstance(entry, list):
        return entry
    if isinstance(entry, dict):
        if ttl_seconds is not None:
            cached_at = entry.get("cached_at", 0)
            if (time.time() - cached_at) > ttl_seconds:
                return None
        return list(entry.get("vuln_ids") or [])
    return None


def _query_osv_batch(normalized_packages, session, timeout):
    """Query OSV.dev `/v1/querybatch` (plus pagination if needed) for packages."""
    all_vuln_ids = []
    for start in range(0, len(normalized_packages), BATCH_CHUNK_SIZE):
        chunk = normalized_packages[start : start + BATCH_CHUNK_SIZE]
        payload = {
            "queries": [
                {"package": {"ecosystem": eco, "name": name}, "version": ver}
                for eco, name, ver in chunk
            ]
        }
        resp = session.post(OSV_BATCH_URL, json=payload, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        results = data.get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise ValueError("Unexpected OSV.dev querybatch response structure")

        for (eco, name, ver), res in zip(chunk, results):
            ids = [str(v["id"]) for v in (res.get("vulns") or []) if isinstance(v, dict) and v.get("id")]
            token = res.get("next_page_token")
            while token:
                page_resp = session.post(
                    OSV_QUERY_URL,
                    json={"package": {"ecosystem": eco, "name": name}, "version": ver, "page_token": token},
                    timeout=timeout,
                )
                page_resp.raise_for_status()
                page_data = page_resp.json()
                ids.extend(
                    str(v["id"]) for v in (page_data.get("vulns") or []) if isinstance(v, dict) and v.get("id")
                )
                token = page_data.get("next_page_token")
            all_vuln_ids.append(ids)
    return all_vuln_ids


def _fetch_missing_vulns(vuln_ids, vuln_store, session, timeout):
    """Fetch full OSV advisory details for IDs not yet present in `vuln_store`."""
    missing = [vid for vid in sorted(set(vuln_ids)) if vid not in vuln_store]
    if not missing:
        return []

    warnings = []

    def fetch_one(vid):
        resp = session.get(OSV_VULN_URL.format(vuln_id=vid), timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or not data.get("id"):
            raise ValueError(f"Invalid OSV payload for {vid}")
        return vid, data

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(missing))) as pool:
        futures = {pool.submit(fetch_one, vid): vid for vid in missing}
        for future in concurrent.futures.as_completed(futures):
            vid = futures[future]
            try:
                fetched_id, data = future.result()
                vuln_store[fetched_id] = data
            except (requests.RequestException, ValueError) as exc:
                warnings.append(f"Failed to fetch advisory {vid}: {exc}")

    return warnings


def lookup_packages(
    packages,
    offline=False,
    timeout=DEFAULT_TIMEOUT,
    cache_path=DEFAULT_CACHE_PATH,
    fallback_path=FALLBACK_DATA_PATH,
    session=None,
):
    """Look up OSV vulnerabilities for pinned packages with cache & offline fallback.

    Accepts dicts (`{"ecosystem", "name", "version"}`) or `(ecosystem, name, version)`
    tuples. Returns one finding dict per input package, sorted by severity/CVSS.
    """
    normalized = [normalize_package(pkg) for pkg in packages]
    if not normalized:
        return []

    cache = load_json_store(cache_path)
    fallback = load_json_store(fallback_path)
    merged_vulns = {**fallback["vulns"], **cache["vulns"]}

    # Deduplicate batch queries while mapping back to all input positions.
    unique_pkgs = []
    seen_keys = {}
    for eco, name, ver in normalized:
        key = _package_key(eco, name, ver)
        if key not in seen_keys:
            seen_keys[key] = (eco, name, ver)
            unique_pkgs.append((key, eco, name, ver))

    pkg_vuln_ids = {}
    pkg_sources = {}
    global_warning = None

    if not offline:
        own_session = session is None
        client = session or requests.Session()
        try:
            batch_ids = _query_osv_batch([(e, n, v) for _, e, n, v in unique_pkgs], client, timeout)
            now = time.time()
            needed_ids = []
            for (key, _, _, _), ids in zip(unique_pkgs, batch_ids):
                pkg_vuln_ids[key] = ids
                pkg_sources[key] = "osv_api"
                cache["packages"][key] = {"vuln_ids": ids, "cached_at": now}
                needed_ids.extend(ids)

            fetch_warnings = _fetch_missing_vulns(needed_ids, cache["vulns"], client, timeout)
            if fetch_warnings:
                global_warning = "; ".join(fetch_warnings[:3])
            save_json_store(cache_path, cache)
            merged_vulns = {**fallback["vulns"], **cache["vulns"]}
        except (requests.RequestException, ValueError) as exc:
            global_warning = f"OSV.dev API unreachable ({exc}); using offline cache/fallback."
        finally:
            if own_session:
                client.close()

    # Fill any unresolved packages (offline mode or API error) from cache or fallback.
    for key, _, _, _ in unique_pkgs:
        if key in pkg_vuln_ids:
            continue
        ttl = None if offline else CACHE_TTL_SECONDS
        cached_ids = _get_cached_vuln_ids(cache, key, ttl_seconds=ttl)
        if cached_ids is not None:
            pkg_vuln_ids[key] = cached_ids
            pkg_sources[key] = "cache"
            continue
        fallback_ids = _get_cached_vuln_ids(fallback, key)
        if fallback_ids is not None:
            pkg_vuln_ids[key] = fallback_ids
            pkg_sources[key] = "offline_fallback"
        else:
            pkg_vuln_ids[key] = []
            pkg_sources[key] = "unavailable"

    results = []
    for eco, name, ver in normalized:
        key = _package_key(eco, name, ver)
        ids = pkg_vuln_ids.get(key, [])
        advisories = []
        for vid in ids:
            raw = merged_vulns.get(vid)
            if raw is None:
                # Preserve the advisory ID even if detail retrieval failed.
                raw = {"id": vid, "summary": "Advisory details unavailable offline."}
            advisories.append(extract_advisory(raw, ecosystem=eco, package_name=name))

        advisories.sort(
            key=lambda a: (
                SEVERITY_ORDER.get(a["severity"], 5),
                -(a["cvss_score"] if a["cvss_score"] is not None else -1.0),
                a["osv_id"],
            )
        )
        pkg_warning = global_warning
        if pkg_sources[key] == "unavailable" and not pkg_warning:
            pkg_warning = f"No offline advisory data available for {eco}:{name}@{ver}."

        results.append(
            {
                "ecosystem": eco,
                "name": name,
                "version": ver,
                "source": pkg_sources[key],
                "warning": pkg_warning,
                "vulnerabilities": advisories,
            }
        )
    return results


def lookup_package(ecosystem, name, version, **kwargs):
    """Convenience wrapper to look up a single `(ecosystem, name, version)` package."""
    return lookup_packages([(ecosystem, name, version)], **kwargs)[0]


def _build_arg_parser():
    parser = argparse.ArgumentParser(description="Look up OSV.dev advisories for a manifest file.")
    parser.add_argument("manifest", help="Path to requirements.txt or package-lock.json")
    parser.add_argument("--offline", action="store_true", help="Use only local cache / fallback data")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    return parser


def main(argv=None):
    """CLI verification entry point for Step 2 vulnerability lookups."""
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))
    from dependency_parser import parse_dependency_file

    args = _build_arg_parser().parse_args(argv)
    try:
        packages, skipped = parse_dependency_file(args.manifest)
    except (OSError, ValueError) as exc:
        sys.exit(f"Error: {exc}")

    findings = lookup_packages(packages, offline=args.offline)
    if args.as_json:
        print(json.dumps({"findings": findings, "skipped": skipped}, indent=2))
        return

    for item in findings:
        vulns = item["vulnerabilities"]
        print(f"{item['ecosystem']}: {item['name']} {item['version']} -> {len(vulns)} advisories ({item['source']})")
        if item["warning"]:
            print(f"  Warning: {item['warning']}")
        for adv in vulns[:5]:
            cves = ", ".join(adv["cve_ids"]) or "no CVE"
            fixed = ", ".join(adv["fixed_versions"]) or "no fix listed"
            score = f"CVSS {adv['cvss_score']}" if adv["cvss_score"] is not None else adv["severity"]
            print(f"  - [{adv['osv_id']} | {cves}] {adv['severity']} ({score}) | fix: {fixed} | {adv['summary']}")
        if len(vulns) > 5:
            print(f"  ... ({len(vulns) - 5} more advisories)")
    for entry in skipped:
        print(f"Skipped (no exact version): {entry}")


if __name__ == "__main__":
    main()

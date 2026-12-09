# Vulnerable Dependency Triage Agent

**Course:** COT4930 — Security (System) Engineering with Generative AI (GenSec)  
**Student:** Liav Dahari (FAU ID: Z23815316)  
**Repository:** [https://github.com/liavdahari/gensec-final](https://github.com/liavdahari/gensec-final)

An automated dependency vulnerability scanner and AI-powered remediation triage agent for **PyPI** (`requirements.txt`) and **npm** (`package-lock.json`) manifests. It combines deterministic manifest parsing, live **OSV.dev** vulnerability advisory retrieval with offline fallback, and citation-grounded **Google Gemini** triage synthesis (with automatic deterministic heuristic fallback).

---

## Architecture

```text
  Manifest (.txt / package-lock.json)
                 │
                 ▼
  ┌──────────────────────────────┐
  │    dependency_parser.py      │  Exact == pins (PyPI) & lockfile v2/v3 (npm)
  └──────────────┬───────────────┘  Reports unpinned lines (e.g., flask>=2.0)
                 │
                 ▼
  ┌──────────────────────────────┐
  │       vuln_lookup.py         │  OSV.dev /v1/querybatch + /v1/vulns/{id}
  │  (.cache/ + osv_fallback)    │  CVSS v3 base scoring & fixed-version filter
  └──────────────┬───────────────┘
                 │
                 ▼
  ┌──────────────────────────────┐
  │       triage_agent.py        │  Risk prioritization + anti-hallucination
  │  (Gemini API / Heuristic)    │  Citation & upgrade version validator
  └──────────────┬───────────────┘
                 │
                 ▼
  ┌──────────────────────────────┐
  │           app.py             │  Rich terminal summary, Markdown, JSON export
  └──────────────────────────────┘
```

### Core Modules
- `dependency_parser.py`: Extracts exact `==` pinned PyPI requirements and npm `lockfileVersion` 2/3 packages (skipping root and `link` entries, resolving nested `node_modules/` and aliases, deduplicating records). Unpinned specs (`>=`, `~=`, wildcards) are returned in `skipped` instead of silently ignored.
- `vuln_lookup.py`: Queries `https://api.osv.dev/v1/querybatch` and `https://api.osv.dev/v1/vulns/{id}`, extracts `OSV`/`CVE`/`GHSA` IDs, computes CVSS v3.0/v3.1 base scores, filters `ECOSYSTEM`/`SEMVER` ranges to the target package (ignoring `GIT` commit hashes), caches results in `.cache/osv_cache.json`, and falls back deterministically to `data/osv_fallback.json` when offline or on network errors.
- `triage_agent.py`: Computes package risk priorities (`Critical`, `High`, `Medium`, `Low`, `None`) from CVSS severity, RCE/prototype-pollution/deserialization impact signals, and upgrade availability. Synthesizes structured 4-section remediation reports via Google Gemini (`GEMINI_API_KEY` from `.env` or Google Cloud Vertex AI ADC via `gcloud auth application-default login`) and verifies all `[OSV/CVE/GHSA ID]` citations and upgrade versions via `validate_grounding()`, automatically falling back to the deterministic heuristic engine when no credentials are configured or grounding fails.
- `app.py`: End-to-end CLI supporting `--offline`, `--format terminal|markdown|json`, `--out <path>`, and `--model <name>`.
- `mcp_server.py`: FastMCP stdio server exposing `list_dependencies`, `check_package`, and `triage_manifest`. Manifest paths are confined to the directory the client was started from.
- `mcp_client.py`: LangChain agent in which Gemini chooses which MCP tools to call. It prints each tool call and warns about advisory IDs that no tool returned.
- `test_triage.py`: Automated `unittest` suite covering parser edge cases, CVSS scoring, OSV extraction, mocked network/timeout fallbacks, grounding validation, and CLI exports.

---

## Setup & Installation

```bash
# Activate virtual environment (or create one with python3 -m venv .venv)
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

Optional authentication for live Google Gemini synthesis (never hardcode keys in source files):

- **Option A — Google Cloud Vertex AI ADC (e.g., on Kali / GCP VM):**
  ```bash
  gcloud auth application-default login
  export GOOGLE_CLOUD_PROJECT=gensec-liav-dahari
  export GOOGLE_CLOUD_LOCATION=global
  export GOOGLE_GENAI_USE_VERTEXAI=true   # use ADC even if an API key is also set
  ```
- **Option B — Gemini API Key (in `.env`):**
  ```env
  GEMINI_API_KEY=your_gemini_api_key_here
  ```

Without `GEMINI_API_KEY` or ADC credentials, the agent automatically runs in deterministic offline heuristic mode.

---

## Usage

### Rich Terminal Triage (Live OSV + Gemini)
```bash
python app.py samples/requirements.txt
python app.py samples/package-lock.json
```

### Deterministic Offline Mode
```bash
python app.py samples/requirements.txt --offline
python app.py samples/package-lock.json --offline
```

### Export Citation-Backed Reports (Markdown / JSON)
```bash
python app.py samples/requirements.txt --offline --format markdown --out triage_report.md
python app.py samples/package-lock.json --offline --format json --out triage_report.json
```

### Agent over MCP (Gemini chooses the tools)
```bash
python mcp_client.py
python mcp_client.py "Scan samples/package-lock.json. What should I fix first?"
```

### Run Automated Tests
```bash
python -m unittest test_triage.py -v
# or with pytest:
pytest test_triage.py -v
```

---

## Verified Sample Findings

### `samples/requirements.txt` (78 Advisories, Overall Risk: Critical)
| Priority | Package | Installed | Advisories | Max CVSS | Recommended Fix | Notes |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| Critical | `langflow` | `1.2.0` | 64 | 9.9 | `1.10.3` | Multiple RCE vectors (e.g., `CVE-2026-10561`); some advisories (e.g., `GHSA-3645-fxcv-hqr4`) list no `fixed` version in OSV |
| Critical | `PyYAML` | `5.3` | 4 | 9.8 | `5.4` | Arbitrary code execution / deserialization (`CVE-2020-1747`, `CVE-2020-14343`) |
| High | `requests` | `2.19.1` | 10 | 7.5 | `2.33.0` | Credential / header exposure (`CVE-2018-18074`, `CVE-2023-32681`, `CVE-2024-47081`) |
| Skipped | `flask>=2.0` | unpinned | — | — | Pin exact `==` | Unpinned specifier flagged in Section 4 warnings |

### `samples/package-lock.json` (15 Advisories, Overall Risk: Critical)
| Priority | Package | Installed | Advisories | Max CVSS | Recommended Fix | Notes |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| Critical | `react-server-dom-webpack` | `19.0.0` | 8 | 10.0 | `19.3.1` | RCE (`CVE-2025-55182` / `GHSA-fv66-9v8q-g76r`) and DoS advisories |
| Critical | `minimist` | `1.2.0` | 2 | 9.8 | `1.2.6` | Prototype pollution (`CVE-2021-44906`, `CVE-2020-7598`) |
| High | `lodash` | `4.17.15` | 5 | 8.1 | `4.18.0` | Code/command injection & prototype pollution (`CVE-2026-4800`, `CVE-2021-23337`, `CVE-2020-8203`) |

---

## Known Limitations
- **Unknown Is Not Safe:** A package with no available advisory data, or a manifest with only unpinned lines, is reported as `Unknown`.
- **Agent Answer Checking:** The MCP client checks advisory IDs only; version numbers in its free-text answers are not verified.
- **Exact Pin Requirement:** `dependency_parser.py` only looks up exact `==` PyPI pins and `package-lock.json` (`lockfileVersion` 2 or 3) packages; version ranges (`>=`, `~=`) and `lockfileVersion` 1 lockfiles are intentionally skipped/rejected rather than guessed.
- **No Transitive Resolution on `requirements.txt`:** Only packages explicitly declared in `requirements.txt` are checked unless a frozen lockfile is provided.
- **Offline Fallback Scope:** `data/osv_fallback.json` caches advisories for the sample manifests; arbitrary unseen packages require live OSV.dev connectivity on first lookup.
- **Unfixed Upstream Advisories:** If OSV lists no `fixed` version (for example `GHSA-3645-fxcv-hqr4` on `langflow`), no automated version bump can claim full remediation and manual compensating controls are required.

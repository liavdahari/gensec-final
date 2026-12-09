"""Automated unit and integration tests for the Vulnerable Dependency Triage Agent."""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import requests
from fastmcp import Client
from fastmcp.exceptions import ToolError

FINAL_DIR = Path(__file__).resolve().parent
if str(FINAL_DIR) not in sys.path:
    sys.path.insert(0, str(FINAL_DIR))

import app  # noqa: E402
import dependency_parser as dp  # noqa: E402
import mcp_client  # noqa: E402
import mcp_server  # noqa: E402
import triage_agent as ta  # noqa: E402
import vuln_lookup as vl  # noqa: E402


class TestDependencyParser(unittest.TestCase):
    """Tests for requirements.txt and package-lock.json parsing."""

    def test_parse_requirements_pins_and_skips(self):
        manifest = "\n".join(
            [
                "# comment line",
                "langflow==1.2.0",
                "PyYAML[yaml]==5.3 ; python_version >= '3.8' # inline comment",
                "requests==2.19.1 \\",
                "    --hash=sha256:deadbeef",
                "flask>=2.0",
                "urllib3~=1.26.0",
                "django==4.2.*",
            ]
        )
        packages, skipped = dp.parse_requirements(manifest)
        self.assertEqual(
            packages,
            [
                {"ecosystem": "PyPI", "name": "langflow", "version": "1.2.0"},
                {"ecosystem": "PyPI", "name": "PyYAML", "version": "5.3"},
                {"ecosystem": "PyPI", "name": "requests", "version": "2.19.1"},
            ],
        )
        self.assertEqual(skipped, ["flask>=2.0", "urllib3~=1.26.0", "django==4.2.*"])

    def test_parse_package_lock_v2_v3_aliases_and_dedup(self):
        lock = {
            "lockfileVersion": 2,
            "packages": {
                "": {"name": "demo-app", "version": "1.0.0"},
                "packages/local-pkg": {"link": True, "resolved": "../local-pkg"},
                "node_modules/lodash": {"version": "4.17.15"},
                "node_modules/a/node_modules/lodash": {"version": "4.17.15"},
                "node_modules/a/node_modules/@scope/pkg": {"version": "1.0.0"},
                "node_modules/my-alias": {"name": "minimist", "version": "1.2.0"},
                "node_modules/missing-ver": {},
            },
        }
        packages, skipped = dp.parse_package_lock(json.dumps(lock))
        self.assertEqual(
            packages,
            [
                {"ecosystem": "npm", "name": "@scope/pkg", "version": "1.0.0"},
                {"ecosystem": "npm", "name": "lodash", "version": "4.17.15"},
                {"ecosystem": "npm", "name": "minimist", "version": "1.2.0"},
            ],
        )
        self.assertEqual(skipped, ["node_modules/missing-ver"])

    def test_parse_package_lock_rejects_v1_and_malformed_json(self):
        with self.assertRaises(ValueError):
            dp.parse_package_lock('{"lockfileVersion": 1, "dependencies": {}}')
        with self.assertRaises(ValueError):
            dp.parse_package_lock("{not-valid-json")

    def test_parse_dependency_file_dispatch_and_errors(self):
        pkgs, skipped = dp.parse_dependency_file(FINAL_DIR / "samples" / "requirements.txt")
        self.assertEqual(len(pkgs), 3)
        self.assertEqual(skipped, ["flask>=2.0"])

        npm_pkgs, npm_skipped = dp.parse_dependency_file(FINAL_DIR / "samples" / "package-lock.json")
        self.assertEqual(len(npm_pkgs), 3)
        self.assertEqual(npm_skipped, [])

        with self.assertRaises(ValueError):
            dp.parse_dependency_file("Cargo.toml")
        with self.assertRaises(FileNotFoundError):
            dp.parse_dependency_file(FINAL_DIR / "samples" / "does_not_exist.txt")


class TestVulnLookup(unittest.TestCase):
    """Tests for OSV.dev schema parsing, CVSS scoring, caching, and fallbacks."""

    def test_compute_cvss3_score_and_severity(self):
        self.assertEqual(vl.compute_cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(vl.compute_cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(vl.compute_cvss3_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N"), 5.6)
        self.assertIsNone(vl.compute_cvss3_score("CVSS:4.0/AV:N/AC:L"))
        self.assertEqual(vl.score_to_severity(9.8), "CRITICAL")
        self.assertEqual(vl.score_to_severity(7.5), "HIGH")
        self.assertEqual(vl.score_to_severity(5.3), "MEDIUM")
        self.assertEqual(vl.score_to_severity(2.0), "LOW")

    def test_extract_advisory_filters_target_package_and_ignores_git(self):
        raw = {
            "id": "GHSA-test-1234-abcd",
            "aliases": ["CVE-2025-0001", "PYSEC-2025-1"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "summary": "",
            "details": "Detailed RCE description in first line.\nMore text.",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "other-pkg"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.1.0"}]}],
                },
                {
                    "package": {"ecosystem": "PyPI", "name": "my_pkg"},
                    "ranges": [
                        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "deadbeef"}]},
                        {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]},
                    ],
                },
            ],
        }
        adv = vl.extract_advisory(raw, ecosystem="PyPI", package_name="My-Pkg")
        self.assertEqual(adv["osv_id"], "GHSA-test-1234-abcd")
        self.assertEqual(adv["cve_ids"], ["CVE-2025-0001"])
        self.assertEqual(adv["ghsa_ids"], ["GHSA-test-1234-abcd"])
        self.assertEqual(adv["severity"], "CRITICAL")
        self.assertEqual(adv["cvss_score"], 9.8)
        self.assertEqual(adv["fixed_versions"], ["1.2.3"])
        self.assertEqual(adv["affected_ranges"], [">=1.0.0, <1.2.3"])
        self.assertIn("Detailed RCE description", adv["summary"])

    def test_lookup_offline_fallback_and_network_error_recovery(self):
        pkgs, _ = dp.parse_dependency_file(FINAL_DIR / "samples" / "package-lock.json")
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "cache.json"
            offline_res = vl.lookup_packages(pkgs, offline=True, cache_path=cache_file)
            self.assertEqual([r["name"] for r in offline_res], ["lodash", "minimist", "react-server-dom-webpack"])
            self.assertTrue(all(r["source"] == "offline_fallback" for r in offline_res))
            self.assertTrue(all(len(r["vulnerabilities"]) > 0 for r in offline_res))

            class BrokenSession:
                def post(self, *args, **kwargs):
                    raise requests.Timeout("simulated timeout")

                def get(self, *args, **kwargs):
                    raise requests.ConnectionError("simulated offline")

                def close(self):
                    pass

            err_res = vl.lookup_package("PyPI", "PyYAML", "5.3", cache_path=cache_file, session=BrokenSession())
            self.assertEqual(err_res["source"], "offline_fallback")
            self.assertIn("simulated timeout", err_res["warning"])
            self.assertEqual(len(err_res["vulnerabilities"]), 4)

    def test_lookup_mocked_online_populates_cache(self):
        class FakeResponse:
            def __init__(self, payload):
                self._payload = payload

            def raise_for_status(self):
                return None

            def json(self):
                return self._payload

        class FakeSession:
            def post(self, url, json=None, timeout=None):
                return FakeResponse({"results": [{"vulns": [{"id": "GHSA-demo-0001-0002"}]}]})

            def get(self, url, timeout=None):
                return FakeResponse(
                    {
                        "id": "GHSA-demo-0001-0002",
                        "aliases": ["CVE-2025-9999"],
                        "summary": "Demo prototype pollution vulnerability",
                        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"}],
                        "affected": [
                            {
                                "package": {"ecosystem": "npm", "name": "demo"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
                            }
                        ],
                    }
                )

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "osv_cache.json"
            res = vl.lookup_package("npm", "demo", "1.0.0", cache_path=cache_file, session=FakeSession())
            self.assertEqual(res["source"], "osv_api")
            self.assertEqual(res["vulnerabilities"][0]["fixed_versions"], ["1.0.1"])
            self.assertTrue(cache_file.exists())

            cached = vl.lookup_package("npm", "demo", "1.0.0", offline=True, cache_path=cache_file)
            self.assertEqual(cached["source"], "cache")
            self.assertEqual(cached["vulnerabilities"][0]["cve_ids"], ["CVE-2025-9999"])


class TestTriageAndPipeline(unittest.TestCase):
    """Tests for risk prioritization, anti-hallucination guardrails, and CLI exports."""

    def test_offline_triage_grounding_and_sections(self):
        pkgs, skipped = dp.parse_dependency_file(FINAL_DIR / "samples" / "requirements.txt")
        findings = vl.lookup_packages(pkgs, offline=True)
        with mock.patch.dict(
            os.environ,
            {"GEMINI_API_KEY": "", "GOOGLE_API_KEY": "", "GOOGLE_GENAI_USE_VERTEXAI": ""},
            clear=False,
        ):
            with mock.patch.object(ta, "load_dotenv", None), mock.patch.object(ta, "_load_vertex_config", return_value=None):
                result = ta.triage_dependencies(
                    findings,
                    skipped=skipped,
                    manifest_path="final/samples/requirements.txt",
                )

        self.assertEqual(result["mode"], "offline_heuristic")
        self.assertEqual(result["summary"]["overall_risk"], "Critical")
        self.assertEqual([p["name"] for p in result["prioritized_findings"]], ["langflow", "PyYAML", "requests"])
        self.assertTrue(result["grounding"]["grounding_passed"])
        report = result["report_markdown"]
        for heading in (
            "## 1. Executive Risk Summary",
            "## 2. Prioritized Package Findings",
            "## 3. Recommended Safe Upgrade Commands",
            "## 4. Skipped/Unpinned Package Warnings",
        ):
            self.assertIn(heading, report)
        self.assertIn("flask>=2.0", report)
        self.assertIn("PyYAML==5.4", report)

    def test_validate_grounding_rejects_hallucinations(self):
        pkgs, skipped = dp.parse_dependency_file(FINAL_DIR / "samples" / "requirements.txt")
        findings = vl.lookup_packages(pkgs, offline=True)
        assessed = [ta.assess_package_risk(item) for item in findings]

        bad_id = ta.validate_grounding("Fix PyYAML==5.4 for [CVE-2099-99999].", findings, assessed)
        self.assertFalse(bad_id["grounding_passed"])
        self.assertIn("CVE-2099-99999", bad_id["unverified_ids"])

        bad_ver = ta.validate_grounding("Upgrade PyYAML==9.9.9 for [CVE-2020-1747].", findings, assessed)
        self.assertFalse(bad_ver["grounding_passed"])
        self.assertIn("PyYAML@9.9.9", bad_ver["unverified_versions"])

        valid = ta.validate_grounding("Upgrade PyYAML==5.4 for [CVE-2020-1747].", findings, assessed)
        self.assertTrue(valid["grounding_passed"])

    def test_minimist_upgrade_never_downgrades_branch(self):
        pkgs, _ = dp.parse_dependency_file(FINAL_DIR / "samples" / "package-lock.json")
        findings = vl.lookup_packages(pkgs, offline=True)
        minimist_finding = next(item for item in findings if item["name"] == "minimist")
        assessed = ta.assess_package_risk(minimist_finding)
        self.assertEqual(assessed["priority"], "Critical")
        self.assertEqual(assessed["recommended_version"], "1.2.6")

    def test_mocked_gemini_hallucination_falls_back_to_heuristic(self):
        pkgs, skipped = dp.parse_dependency_file(FINAL_DIR / "samples" / "package-lock.json")
        findings = vl.lookup_packages(pkgs, offline=True)

        fake_client = mock.MagicMock()
        fake_client.models.generate_content.return_value = SimpleNamespace(
            text="## 1. Executive Risk Summary\nFake [CVE-2099-0001] in lodash@9.9.9"
        )
        fake_genai = SimpleNamespace(Client=mock.MagicMock(return_value=fake_client))
        fake_types = SimpleNamespace(
            HttpOptions=mock.MagicMock(return_value=object()),
            AutomaticFunctionCallingConfig=mock.MagicMock(return_value=object()),
            GenerateContentConfig=mock.MagicMock(return_value=object()),
        )

        with mock.patch.object(ta, "genai", fake_genai), mock.patch.object(ta, "types", fake_types):
            result = ta.triage_dependencies(findings, skipped=skipped, api_key="test-key")

        self.assertEqual(result["mode"], "offline_heuristic")
        self.assertIn("Grounding check failed", result["notice"])
        self.assertTrue(result["grounding"]["grounding_passed"])

    def test_mocked_gemini_valid_response_succeeds(self):
        pkgs, skipped = dp.parse_dependency_file(FINAL_DIR / "samples" / "package-lock.json")
        findings = vl.lookup_packages(pkgs, offline=True)

        fake_client = mock.MagicMock()
        fake_client.models.generate_content.return_value = SimpleNamespace(
            text=(
                "## 1. Executive Risk Summary\nCritical risk.\n"
                "## 2. Prioritized Package Findings\n"
                "- react-server-dom-webpack@19.0.0 [CVE-2025-55182] -> 19.3.1\n"
                "- minimist@1.2.0 [CVE-2021-44906] -> 1.2.6\n"
                "- lodash@4.17.15 [CVE-2026-4800] -> 4.18.0\n"
                "## 3. Recommended Safe Upgrade Commands\n"
                "npm install react-server-dom-webpack@19.3.1 minimist@1.2.6 lodash@4.18.0\n"
                "## 4. Skipped/Unpinned Package Warnings\nNone.\n"
            )
        )
        fake_genai = SimpleNamespace(Client=mock.MagicMock(return_value=fake_client))
        fake_types = SimpleNamespace(
            HttpOptions=mock.MagicMock(return_value=object()),
            AutomaticFunctionCallingConfig=mock.MagicMock(return_value=object()),
            GenerateContentConfig=mock.MagicMock(return_value=object()),
        )

        with mock.patch.object(ta, "genai", fake_genai), mock.patch.object(ta, "types", fake_types):
            result = ta.triage_dependencies(findings, skipped=skipped, api_key="test-key")

        self.assertEqual(result["mode"], "gemini")
        self.assertTrue(result["grounding"]["grounding_passed"])
        self.assertIn("CVE-2025-55182", result["grounding"]["cited_ids"])

    def test_mocked_vertexai_adc_succeeds(self):
        pkgs, skipped = dp.parse_dependency_file(FINAL_DIR / "samples" / "package-lock.json")
        findings = vl.lookup_packages(pkgs, offline=True)

        fake_creds = object()
        fake_client = mock.MagicMock()
        fake_client.models.generate_content.return_value = SimpleNamespace(
            text=(
                "## 1. Executive Risk Summary\nCritical risk.\n"
                "## 2. Prioritized Package Findings\n"
                "- react-server-dom-webpack@19.0.0 [CVE-2025-55182] -> 19.3.1\n"
                "- minimist@1.2.0 [CVE-2021-44906] -> 1.2.6\n"
                "- lodash@4.17.15 [CVE-2026-4800] -> 4.18.0\n"
                "## 3. Recommended Safe Upgrade Commands\n"
                "npm install react-server-dom-webpack@19.3.1 minimist@1.2.6 lodash@4.18.0\n"
                "## 4. Skipped/Unpinned Package Warnings\nNone.\n"
            )
        )
        fake_genai = SimpleNamespace(Client=mock.MagicMock(return_value=fake_client))
        fake_types = SimpleNamespace(
            HttpOptions=mock.MagicMock(return_value=object()),
            AutomaticFunctionCallingConfig=mock.MagicMock(return_value=object()),
            GenerateContentConfig=mock.MagicMock(return_value=object()),
        )
        vertex_cfg = {"credentials": fake_creds, "project": "gensec-liav-dahari", "location": "us-central1"}

        with mock.patch.dict(
            os.environ,
            {"GEMINI_API_KEY": "", "GOOGLE_API_KEY": "", "GOOGLE_GENAI_USE_VERTEXAI": ""},
            clear=False,
        ):
            with (
                mock.patch.object(ta, "load_dotenv", None),
                mock.patch.object(ta, "_load_vertex_config", return_value=vertex_cfg),
                mock.patch.object(ta, "genai", fake_genai),
                mock.patch.object(ta, "types", fake_types),
            ):
                result = ta.triage_dependencies(findings, skipped=skipped)

        self.assertEqual(result["mode"], "vertexai")
        self.assertEqual(result["model"], ta.DEFAULT_VERTEX_MODEL)
        self.assertTrue(result["grounding"]["grounding_passed"])
        call_kwargs = fake_genai.Client.call_args.kwargs
        self.assertTrue(call_kwargs["vertexai"])
        self.assertIs(call_kwargs["credentials"], fake_creds)
        self.assertEqual(call_kwargs["project"], "gensec-liav-dahari")
        self.assertEqual(call_kwargs["location"], "us-central1")

    def test_vertexai_adc_detection_with_gcloud_file(self):
        fake_creds = object()
        with tempfile.TemporaryDirectory() as tmp:
            gcloud_dir = Path(tmp)
            (gcloud_dir / "application_default_credentials.json").write_text("{}", encoding="utf-8")
            (gcloud_dir / "configurations").mkdir()
            (gcloud_dir / "configurations" / "config_default").write_text(
                "[core]\nproject = custom-gcp-proj\n",
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {
                    "CLOUDSDK_CONFIG": str(gcloud_dir),
                    "GOOGLE_CLOUD_PROJECT": "",
                    "GCLOUD_PROJECT": "",
                    "VERTEXAI_PROJECT": "",
                    "GOOGLE_CLOUD_LOCATION": "",
                    "GOOGLE_APPLICATION_CREDENTIALS": "",
                    "GOOGLE_GENAI_USE_VERTEXAI": "",
                },
                clear=False,
            ):
                with mock.patch.object(ta, "load_dotenv", None), mock.patch("google.auth.default", return_value=(fake_creds, None)):
                    cfg = ta._load_vertex_config()

        self.assertIsNotNone(cfg)
        self.assertIs(cfg["credentials"], fake_creds)
        self.assertEqual(cfg["project"], "custom-gcp-proj")
        self.assertEqual(cfg["location"], "global")

    def test_end_to_end_cli_exports_markdown_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            md_out = Path(tmp) / "triage.md"
            json_out = Path(tmp) / "triage.json"

            app.main([str(FINAL_DIR / "samples" / "requirements.txt"), "--offline", "--format", "markdown", "--out", str(md_out)])
            app.main([str(FINAL_DIR / "samples" / "package-lock.json"), "--offline", "--out", str(json_out)])

            md_text = md_out.read_text(encoding="utf-8")
            self.assertIn("# Vulnerable Dependency Triage Report", md_text)
            self.assertIn("flask>=2.0", md_text)

            payload = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["overall_risk"], "Critical")
            self.assertTrue(payload["grounding"]["grounding_passed"])
            self.assertEqual(
                [p["name"] for p in payload["prioritized_findings"]],
                ["react-server-dom-webpack", "minimist", "lodash"],
            )


class TestUncheckedVerdict(unittest.TestCase):
    """Missing advisory data must never be reported as safe."""

    def test_unavailable_package_is_unknown_not_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            finding = vl.lookup_package("PyPI", "django", "1.11.0", offline=True, cache_path=Path(tmp) / "c.json")
        result = ta.triage_dependencies([finding], offline=True)
        self.assertEqual(result["summary"]["overall_risk"], "Unknown")
        self.assertEqual(result["summary"]["unchecked_packages"], 1)
        self.assertEqual(result["prioritized_findings"][0]["upgrade_status"], "not_checked")
        self.assertNotIn("No known OSV advisories", result["report_markdown"])

    def test_manifest_with_only_skipped_lines_is_unknown(self):
        result = ta.triage_dependencies([], skipped=["flask>=2.0"], offline=True)
        self.assertEqual(result["summary"]["overall_risk"], "Unknown")


class TestMcp(unittest.TestCase):
    """Tests for the MCP server tools and the client's citation check."""

    @staticmethod
    def _call(tool, arguments):
        """Call a server tool through an in-memory MCP client."""

        async def run():
            async with Client(mcp_server.mcp) as client:
                return (await client.call_tool(tool, arguments)).data

        with mock.patch.dict(os.environ, {"TRIAGE_WORKSPACE": str(FINAL_DIR)}):
            return asyncio.run(run())

    def test_triage_manifest_tool(self):
        data = self._call("triage_manifest", {"manifest_path": "samples/package-lock.json", "offline": True})
        self.assertEqual(data["summary"]["overall_risk"], "Critical")
        self.assertEqual(data["packages"][0]["name"], "react-server-dom-webpack")

    def test_tools_reject_paths_outside_workspace_and_bad_ecosystem(self):
        with self.assertRaises(ToolError):
            self._call("list_dependencies", {"manifest_path": "../../secrets.txt"})
        with self.assertRaises(ToolError):
            self._call("check_package", {"ecosystem": "Cargo", "name": "x", "version": "1"})

    def test_client_flags_ids_that_no_tool_returned(self):
        unverified = mcp_client.find_unverified_ids(
            "See CVE-2020-1747 and CVE-2099-0001.", ['{"cve_ids": ["CVE-2020-1747"]}']
        )
        self.assertEqual(unverified, ["CVE-2099-0001"])


if __name__ == "__main__":
    unittest.main()

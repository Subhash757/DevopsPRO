"""Automated Python unit tests for the DevSecOps Security Pipeline."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from app.demo_api import SECURITY_HEADERS, create_app, is_safe_local_target  # noqa: E402


def load_security_checks_module():
    """Load ``security/security-checks.py`` cleanly by file path."""
    module_path = ROOT_DIR / "security" / "security-checks.py"
    spec = importlib.util.spec_from_file_location("security_checks", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestDashboardAndApi(unittest.TestCase):
    """Tests for the frontend assets, Flask routes, and security headers."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.reports_path = Path(self.temp_dir.name)
        self.app = create_app(reports_dir=self.reports_path)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_frontend_files_exist(self) -> None:
        for rel in ("app/index.html", "app/style.css", "app/app.js"):
            self.assertTrue((ROOT_DIR / rel).is_file(), f"Missing {rel}")

    def test_dashboard_page_serves_with_security_headers(self) -> None:
        with self.client.get("/") as resp:
            self.assertEqual(resp.status_code, 200)
            body = resp.get_data(as_text=True)
            self.assertIn("DevSecOps Security Dashboard", body)
            self.assertIn("5-Stage Jenkins CI/CD Pipeline", body)
            for header_name, expected_val in SECURITY_HEADERS.items():
                self.assertEqual(resp.headers.get(header_name), expected_val)

    def test_health_and_local_api_endpoints(self) -> None:
        with self.client.get("/health") as health:
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.get_json()["status"], "healthy")

        with self.client.get("/users/settings/v1") as settings:
            self.assertEqual(settings.status_code, 200)
            self.assertEqual(settings.get_json()["endpoint"], "/users/settings/v1")

        with self.client.get("/geofence/users/v1") as geofence:
            self.assertEqual(geofence.status_code, 200)
            self.assertEqual(geofence.get_json()["endpoint"], "/geofence/users/v1")

    def test_reports_endpoint_serves_json(self) -> None:
        sample = {"pipeline_status": "PASS", "critical_vulnerabilities": 0}
        (self.reports_path / "security-summary.json").write_text(json.dumps(sample), encoding="utf-8")

        with self.client.get("/reports/security-summary.json") as resp:
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["pipeline_status"], "PASS")

    def test_safe_local_target_validation(self) -> None:
        self.assertTrue(is_safe_local_target("http://localhost:8080"))
        self.assertTrue(is_safe_local_target("http://127.0.0.1:8080/health"))
        self.assertFalse(is_safe_local_target("https://example.com/api"))
        self.assertFalse(is_safe_local_target("ftp://localhost:21"))


class TestSecurityChecks(unittest.TestCase):
    """Tests for AST scanning, secret pattern detection, and security gates."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.sec = load_security_checks_module()

    def test_ast_scanner_detects_unsafe_eval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "unsafe_sample.py"
            bad_file.write_text("value = eval('1 + 1')\n", encoding="utf-8")
            findings = self.sec.scan_python_ast([Path(tmp)])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["id"], "AST-EVAL")
            self.assertEqual(findings[0]["severity"], "HIGH")

    def test_project_source_has_zero_ast_or_secret_findings(self) -> None:
        ast_findings = self.sec.scan_python_ast([ROOT_DIR / "app", ROOT_DIR / "security", ROOT_DIR / "tests"])
        self.assertEqual(ast_findings, [], f"Unexpected AST findings: {ast_findings}")

        secret_findings = self.sec.scan_repo_secrets(ROOT_DIR)
        self.assertEqual(secret_findings, [], f"Unexpected secret findings: {secret_findings}")

    def test_secret_detector_catches_synthetic_key(self) -> None:
        synthetic_aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        findings = self.sec.scan_text_for_secrets(f'token = "{synthetic_aws_key}"', "sample.py")
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_security_gate_blocks_critical_and_passes_clean(self) -> None:
        clean_scanners = [
            {"status": "PASS", "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0}},
            {"status": "PASS", "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0}},
        ]
        pass_gate = self.sec.evaluate_security_gate(clean_scanners, [])
        self.assertTrue(pass_gate["gate_passed"])
        self.assertEqual(pass_gate["pipeline_status"], "PASS")

        vuln_scanners = [
            {"status": "FAIL", "severities": {"critical": 1, "high": 0, "medium": 0, "low": 0}},
        ]
        fail_gate = self.sec.evaluate_security_gate(vuln_scanners, [])
        self.assertFalse(fail_gate["gate_passed"])
        self.assertEqual(fail_gate["pipeline_status"], "FAIL")
        self.assertEqual(fail_gate["critical_vulnerabilities"], 1)

    def test_remote_target_blocked_without_explicit_authorization(self) -> None:
        res = self.sec.check_http_endpoints(
            "https://unauthorized-remote.example.com",
            ["/users/settings/v1"],
            allow_remote=False,
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["findings"][0]["id"], "TARGET-UNSAFE")

    def test_dependency_check_validates_runtime_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = self.sec.run_dependency_check(Path(tmp), run_audit=False)
            self.assertEqual(res["status"], "PASS")
            self.assertIn("Flask", res["installed"])
            self.assertIn("requests", res["installed"])

    def test_skip_http_check_avoids_probing_unstarted_app(self) -> None:
        summary = self.sec.build_summary_report(aggregate_only=True, skip_http_check=True)
        stage4 = next(s for s in summary["stages"] if s["number"] == 4)
        self.assertEqual(stage4["status"], "PENDING")


if __name__ == "__main__":
    unittest.main()

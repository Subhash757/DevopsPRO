"""Automated security validation and report aggregation for the DevSecOps pipeline.

Runs available local/CI security scanners (Bandit, Gitleaks, Trivy, OWASP ZAP,
dependency checks), performs built-in Python AST, secret, Dockerfile, and HTTP
security-header checks, enforces configured security gates, and writes
``reports/security-summary.json`` for the Security Dashboard.
"""

from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import importlib.metadata
import json
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

ROOT_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT_DIR / "reports"
APP_DIR = ROOT_DIR / "app"
SECURITY_DIR = ROOT_DIR / "security"
TESTS_DIR = ROOT_DIR / "tests"

DEFAULT_DOCKER_IMAGE = "devsecops-security-dashboard:latest"
DEFAULT_TARGET_URL = "http://127.0.0.1:8080"
DEFAULT_API_PATHS = ["/health", "/users/settings/v1", "/geofence/users/v1"]

REQUIRED_SECURITY_HEADERS = [
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "referrer-policy",
]

UNSAFE_CALL_NAMES = {
    "eval": ("HIGH", "Use of eval() can execute arbitrary code."),
    "exec": ("HIGH", "Use of exec() can execute arbitrary code."),
}

UNSAFE_DOTTED_CALLS = {
    "pickle.loads": ("HIGH", "pickle.loads() on untrusted data risks code execution."),
    "pickle.load": ("HIGH", "pickle.load() on untrusted data risks code execution."),
    "marshal.loads": ("MEDIUM", "marshal.loads() is unsafe for untrusted input."),
    "yaml.load": ("HIGH", "yaml.load() without SafeLoader can execute arbitrary tags."),
}

SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    (
        "Private Key Material",
        re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "Hardcoded Credential Assignment",
        re.compile(
            r"""(?i)\b(?:api_key|secret_key|access_token|auth_token|password)\b\s*[:=]\s*["'][A-Za-z0-9_\-/@+]{12,}["']"""
        ),
    ),
]


class AstSecurityVisitor(ast.NodeVisitor):
    """AST visitor that detects common unsafe Python coding patterns."""

    def __init__(self, file_label: str) -> None:
        self.file_label = file_label
        self.findings: List[Dict[str, Any]] = []

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        call_name = self._resolve_call_name(node.func)

        if call_name in UNSAFE_CALL_NAMES:
            severity, desc = UNSAFE_CALL_NAMES[call_name]
            self.findings.append(
                {
                    "tool": "Built-in AST SAST",
                    "id": f"AST-{call_name.upper()}",
                    "title": f"Unsafe call to {call_name}()",
                    "severity": severity,
                    "location": f"{self.file_label}:{node.lineno}",
                    "description": desc,
                }
            )
        elif call_name in UNSAFE_DOTTED_CALLS:
            if call_name == "yaml.load" and self._uses_safe_loader(node):
                self.generic_visit(node)
                return
            severity, desc = UNSAFE_DOTTED_CALLS[call_name]
            self.findings.append(
                {
                    "tool": "Built-in AST SAST",
                    "id": "AST-UNSAFE-DESERIALIZE",
                    "title": f"Unsafe call to {call_name}()",
                    "severity": severity,
                    "location": f"{self.file_label}:{node.lineno}",
                    "description": desc,
                }
            )
        elif call_name.startswith("subprocess.") and self._has_true_kwarg(node, "shell"):
            self.findings.append(
                {
                    "tool": "Built-in AST SAST",
                    "id": "AST-SHELL-TRUE",
                    "title": f"{call_name}() invoked with shell=True",
                    "severity": "HIGH",
                    "location": f"{self.file_label}:{node.lineno}",
                    "description": "Avoid shell=True to prevent command injection.",
                }
            )

        self.generic_visit(node)

    @staticmethod
    def _resolve_call_name(func: ast.AST) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            return f"{func.value.id}.{func.attr}"
        return ""

    @staticmethod
    def _has_true_kwarg(node: ast.Call, kwarg_name: str) -> bool:
        for kw in node.keywords:
            if kw.arg == kwarg_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
        return False

    @staticmethod
    def _uses_safe_loader(node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "Loader" and isinstance(kw.value, ast.Attribute):
                if kw.value.attr in {"SafeLoader", "CSafeLoader"}:
                    return True
        return False


def scan_python_ast(directories: List[Path]) -> List[Dict[str, Any]]:
    """Scan Python source files under ``directories`` using AST security rules."""
    findings: List[Dict[str, Any]] = []
    for base_dir in directories:
        if not base_dir.exists():
            continue
        for py_file in sorted(base_dir.rglob("*.py")):
            try:
                source = py_file.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=str(py_file))
            except (OSError, SyntaxError) as exc:
                findings.append(
                    {
                        "tool": "Built-in AST SAST",
                        "id": "AST-PARSE-ERROR",
                        "title": "Failed to parse Python file",
                        "severity": "MEDIUM",
                        "location": str(py_file),
                        "description": str(exc),
                    }
                )
                continue

            rel_path = _safe_relative(py_file)
            visitor = AstSecurityVisitor(rel_path)
            visitor.visit(tree)
            findings.extend(visitor.findings)
    return findings


def scan_text_for_secrets(text: str, location_label: str) -> List[Dict[str, Any]]:
    """Scan text line-by-line for common accidentally committed secret patterns."""
    findings: List[Dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if "gitleaks:allow" in stripped or "nosec" in stripped:
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(
                    {
                        "tool": "Built-in Secret Scan",
                        "id": "SECRET-PATTERN",
                        "title": f"Potential {label} detected",
                        "severity": "CRITICAL",
                        "location": f"{location_label}:{line_no}",
                        "description": "Remove hardcoded credentials and store secrets in Jenkins credentials or environment variables.",
                    }
                )
    return findings


def scan_repo_secrets(root_dir: Path) -> List[Dict[str, Any]]:
    """Scan tracked source/config directories for exposed secret patterns."""
    allowed_suffixes = {
        ".py",
        ".html",
        ".css",
        ".js",
        ".txt",
        ".conf",
        ".toml",
        ".yml",
        ".yaml",
        ".md",
        ".env",
    }
    excluded_dirs = {".git", "__pycache__", "reports", ".venv", "venv", "node_modules"}
    findings: List[Dict[str, Any]] = []

    for path in sorted(root_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in excluded_dirs for part in path.parts):
            continue
        if path.suffix.lower() not in allowed_suffixes and path.name not in {"Dockerfile", "Jenkinsfile"}:
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text_for_secrets(content, _safe_relative(path)))
    return findings


def validate_dockerfile(dockerfile_path: Path) -> List[Dict[str, Any]]:
    """Check Dockerfile against basic container hardening guidelines."""
    if not dockerfile_path.exists():
        return [
            {
                "tool": "Dockerfile Validation",
                "id": "DOCKER-MISSING",
                "title": "Dockerfile not found",
                "severity": "MEDIUM",
                "location": "Dockerfile",
                "description": "Create Dockerfile to containerize the application.",
            }
        ]

    content = dockerfile_path.read_text(encoding="utf-8")
    findings: List[Dict[str, Any]] = []
    lines = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")]

    if any(line.upper().startswith("FROM ") and ":latest" in line.lower() for line in lines):
        findings.append(
            {
                "tool": "Dockerfile Validation",
                "id": "DOCKER-LATEST-TAG",
                "title": "Base image uses :latest tag",
                "severity": "LOW",
                "location": "Dockerfile",
                "description": "Pin a specific image tag for reproducible builds.",
            }
        )
    if not any(line.upper().startswith("HEALTHCHECK ") for line in lines):
        findings.append(
            {
                "tool": "Dockerfile Validation",
                "id": "DOCKER-NO-HEALTHCHECK",
                "title": "Missing HEALTHCHECK instruction",
                "severity": "LOW",
                "location": "Dockerfile",
                "description": "Add a container HEALTHCHECK instruction.",
            }
        )
    return findings


def is_authorized_target(url: str, allow_remote: bool = False) -> bool:
    """Validate that a target URL is safe (localhost by default)."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    if parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return True
    return allow_remote


def check_http_endpoints(
    base_url: str,
    paths: List[str],
    allow_remote: bool = False,
) -> Dict[str, Any]:
    """Probe target HTTP endpoints and verify security headers."""
    if not is_authorized_target(base_url, allow_remote=allow_remote):
        return {
            "status": "FAIL",
            "details": f"Refused unauthorized non-local target URL: {base_url}. Pass --allow-remote only for authorized targets.",
            "findings": [
                {
                    "tool": "API Security Check",
                    "id": "TARGET-UNSAFE",
                    "title": "Unauthorized remote target blocked",
                    "severity": "HIGH",
                    "location": base_url,
                    "description": "Active scanning of non-local URLs requires explicit authorization (--allow-remote).",
                }
            ],
            "endpoints": [],
        }

    findings: List[Dict[str, Any]] = []
    endpoint_results: List[Dict[str, str]] = []
    base_clean = base_url.rstrip("/")

    for path in paths:
        norm_path = path if path.startswith("/") else f"/{path}"
        full_url = f"{base_clean}{norm_path}"
        try:
            resp = requests.get(full_url, timeout=2)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            missing = [h for h in REQUIRED_SECURITY_HEADERS if h not in headers_lower]
            ok = 200 <= resp.status_code < 400 and not missing

            if resp.status_code >= 400:
                findings.append(
                    {
                        "tool": "API Security Check",
                        "id": "HTTP-STATUS",
                        "title": f"Endpoint returned HTTP {resp.status_code}",
                        "severity": "MEDIUM",
                        "location": full_url,
                        "description": "Expected 2xx/3xx status from deployed endpoint.",
                    }
                )
            for hdr in missing:
                findings.append(
                    {
                        "tool": "API Security Check",
                        "id": "MISSING-HEADER",
                        "title": f"Missing security header: {hdr}",
                        "severity": "MEDIUM",
                        "location": full_url,
                        "description": "Configure Nginx or application middleware to emit this security header.",
                    }
                )

            endpoint_results.append(
                {
                    "path": norm_path,
                    "purpose": f"HTTP {resp.status_code}",
                    "status": "PASS" if ok else "FAIL",
                    "headersNote": (
                        "All core security headers present"
                        if not missing
                        else f"Missing headers: {', '.join(missing)}"
                    ),
                }
            )
        except requests.RequestException as exc:
            endpoint_results.append(
                {
                    "path": norm_path,
                    "purpose": "Unreachable",
                    "status": "PENDING",
                    "headersNote": f"Target not running ({exc.__class__.__name__})",
                }
            )

    if all(ep["status"] == "PENDING" for ep in endpoint_results):
        return {
            "status": "PENDING",
            "details": f"Target {base_clean} is not running; start app or container for live checks.",
            "findings": findings,
            "endpoints": endpoint_results,
        }

    overall = "PASS" if not findings and all(ep["status"] == "PASS" for ep in endpoint_results) else "FAIL"
    return {
        "status": overall,
        "details": f"Checked {len(endpoint_results)} endpoint(s) at {base_clean}",
        "findings": findings,
        "endpoints": endpoint_results,
    }


def _safe_relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT_DIR.resolve()).as_posix()
    except ValueError:
        return path.name


def _run_tool(cmd: List[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # nosec B603
            cmd,
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=124,
            stdout="",
            stderr=f"Command timed out after {timeout}s",
        )


def _find_bandit_cmd() -> Optional[List[str]]:
    exe = shutil.which("bandit")
    if exe:
        return [exe]
    probe = _run_tool([sys.executable, "-m", "bandit", "--version"], timeout=15)
    if probe.returncode == 0:
        return [sys.executable, "-m", "bandit"]
    return None


def parse_bandit_report(report_path: Path) -> Dict[str, Any]:
    """Parse Bandit JSON report into normalized counts and findings."""
    if not report_path.exists():
        return {
            "status": "PENDING",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [],
            "details": "Bandit report not generated yet",
        }

    data = json.loads(report_path.read_text(encoding="utf-8"))
    results = data.get("results", [])
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    findings: List[Dict[str, Any]] = []

    for item in results:
        sev = str(item.get("issue_severity", "LOW")).upper()
        key = sev.lower()
        if key in counts:
            counts[key] += 1
        findings.append(
            {
                "tool": "Bandit",
                "id": item.get("test_id", "BANDIT"),
                "title": item.get("issue_text", "Bandit issue"),
                "severity": sev,
                "location": f"{item.get('filename', '?')}:{item.get('line_number', 0)}",
                "description": item.get("test_name", ""),
            }
        )

    passed = counts["critical"] == 0 and counts["high"] == 0
    return {
        "status": "PASS" if passed else "FAIL",
        "severities": counts,
        "findings": findings,
        "details": f"{len(results)} Bandit finding(s) (High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']})",
    }


def parse_gitleaks_report(report_path: Path) -> Dict[str, Any]:
    """Parse Gitleaks JSON report into normalized counts and findings."""
    if not report_path.exists():
        return {
            "status": "PENDING",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [],
            "details": "Gitleaks report not generated yet",
        }

    raw = report_path.read_text(encoding="utf-8").strip()
    leaks = json.loads(raw) if raw else []
    if not isinstance(leaks, list):
        leaks = []

    findings = [
        {
            "tool": "Gitleaks",
            "id": leak.get("RuleID", "SECRET"),
            "title": leak.get("Description", "Exposed secret detected"),
            "severity": "CRITICAL",
            "location": f"{leak.get('File', '?')}:{leak.get('StartLine', 0)}",
            "description": "Rotate exposed credential immediately and remove from Git history.",
        }
        for leak in leaks
    ]
    return {
        "status": "PASS" if len(leaks) == 0 else "FAIL",
        "severities": {"critical": len(leaks), "high": 0, "medium": 0, "low": 0},
        "findings": findings,
        "details": f"{len(leaks)} exposed secret(s) found",
    }


def parse_trivy_report(report_path: Path) -> Dict[str, Any]:
    """Parse Trivy JSON report into normalized counts and findings."""
    if not report_path.exists():
        return {
            "status": "PENDING",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [],
            "details": "Trivy report not generated yet",
        }

    data = json.loads(report_path.read_text(encoding="utf-8"))
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    findings: List[Dict[str, Any]] = []

    for result in data.get("Results", []):
        target = result.get("Target", "image")
        for vuln in result.get("Vulnerabilities") or []:
            sev = str(vuln.get("Severity", "LOW")).upper()
            key = sev.lower()
            if key in counts:
                counts[key] += 1
            if sev in {"CRITICAL", "HIGH"}:
                findings.append(
                    {
                        "tool": "Trivy",
                        "id": vuln.get("VulnerabilityID", "CVE"),
                        "title": f"{vuln.get('PkgName', 'package')} ({vuln.get('InstalledVersion', '?')})",
                        "severity": sev,
                        "location": target,
                        "description": vuln.get("Title", "Container package vulnerability"),
                    }
                )

    passed = counts["critical"] == 0
    return {
        "status": "PASS" if passed else "FAIL",
        "severities": counts,
        "findings": findings[:25],
        "details": f"Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}",
    }


def parse_zap_report(report_path: Path) -> Dict[str, Any]:
    """Parse OWASP ZAP JSON report into normalized counts and findings."""
    if not report_path.exists():
        return {
            "status": "PENDING",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [],
            "details": "OWASP ZAP report not generated yet",
        }

    data = json.loads(report_path.read_text(encoding="utf-8"))
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    findings: List[Dict[str, Any]] = []
    risk_map = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "LOW"}

    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            risk_code = str(alert.get("riskcode", "1"))
            sev = risk_map.get(risk_code, "LOW")
            counts[sev.lower()] += 1
            if sev in {"HIGH", "MEDIUM"}:
                findings.append(
                    {
                        "tool": "OWASP ZAP",
                        "id": f"ZAP-{alert.get('pluginid', 'ALERT')}",
                        "title": alert.get("name", "ZAP Security Alert"),
                        "severity": sev,
                        "location": site.get("@name", DEFAULT_TARGET_URL),
                        "description": alert.get("riskdesc", ""),
                    }
                )

    passed = counts["high"] == 0 and counts["critical"] == 0
    return {
        "status": "PASS" if passed else "FAIL",
        "severities": counts,
        "findings": findings[:25],
        "details": f"High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}",
    }


def run_bandit(reports_dir: Path) -> Dict[str, Any]:
    """Execute Bandit if available and return parsed results."""
    report_path = reports_dir / "bandit-report.json"
    cmd = _find_bandit_cmd()
    if cmd is None:
        return parse_bandit_report(report_path) if report_path.exists() else {
            "status": "PENDING",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [],
            "details": "Bandit CLI not installed (install via: pip install bandit)",
        }

    full_cmd = [*cmd, "-r", "app", "security", "tests", "-f", "json", "-o", str(report_path)]
    _run_tool(full_cmd)
    return parse_bandit_report(report_path)


def run_gitleaks(reports_dir: Path) -> Dict[str, Any]:
    """Execute Gitleaks if available and return parsed results."""
    report_path = reports_dir / "gitleaks-report.json"
    exe = shutil.which("gitleaks")
    if exe is None:
        return parse_gitleaks_report(report_path) if report_path.exists() else {
            "status": "PENDING",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [],
            "details": "Gitleaks CLI not installed (built-in secret validation ran instead)",
        }

    config_flag = ["--config", str(ROOT_DIR / ".gitleaks.toml")] if (ROOT_DIR / ".gitleaks.toml").exists() else []
    git_dir_exists = (ROOT_DIR / ".git").exists()
    mode_flags = [] if git_dir_exists else ["--no-git"]
    _run_tool(
        [
            exe,
            "detect",
            "--source",
            str(ROOT_DIR),
            *config_flag,
            *mode_flags,
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
        ]
    )
    return parse_gitleaks_report(report_path)


def run_trivy(reports_dir: Path, image_name: str, execute_trivy: bool) -> Dict[str, Any]:
    """Execute Trivy image scan if requested and installed, or parse existing report."""
    report_path = reports_dir / "trivy-report.json"
    exe = shutil.which("trivy")
    if execute_trivy and exe:
        _run_tool(
            [
                exe,
                "image",
                "--ignorefile",
                str(ROOT_DIR / ".trivyignore"),
                "--format",
                "json",
                "--output",
                str(report_path),
                image_name,
            ],
            timeout=180,
        )
        return parse_trivy_report(report_path)

    if report_path.exists():
        return parse_trivy_report(report_path)

    return {
        "status": "PENDING",
        "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "findings": [],
        "details": "Trivy CLI not run yet (build Docker image and run trivy image scan)",
    }


def _parse_requirements(req_file: Path) -> List[str]:
    """Extract package names from requirements.txt."""
    packages: List[str] = []
    for raw_line in req_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        pkg_name = re.split(r"[<>=!~;\[\s]", line, maxsplit=1)[0].strip()
        if pkg_name:
            packages.append(pkg_name)
    return packages


def run_dependency_check(reports_dir: Path, run_audit: bool = True) -> Dict[str, Any]:
    """Verify project dependencies in requirements.txt and run pip-audit if available."""
    report_path = reports_dir / "dependency-report.json"
    req_file = ROOT_DIR / "requirements.txt"
    findings: List[Dict[str, Any]] = []

    if not req_file.exists():
        payload = {
            "status": "FAIL",
            "details": "requirements.txt is missing",
            "findings": [
                {
                    "tool": "Dependency Check",
                    "id": "REQ-MISSING",
                    "title": "requirements.txt not found",
                    "severity": "HIGH",
                    "location": "requirements.txt",
                    "description": "Create requirements.txt to pin project dependencies.",
                }
            ],
        }
        report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return payload

    runtime_required = {"flask", "requests"}
    declared = _parse_requirements(req_file)
    missing_runtime: List[str] = []
    missing_optional: List[str] = []
    installed_versions: Dict[str, str] = {}

    for pkg in declared:
        try:
            installed_versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            if pkg.lower() in runtime_required:
                missing_runtime.append(pkg)
            else:
                missing_optional.append(pkg)

    for pkg in missing_runtime:
        findings.append(
            {
                "tool": "Dependency Check",
                "id": "DEP-MISSING-RUNTIME",
                "title": f"Required runtime package not installed: {pkg}",
                "severity": "HIGH",
                "location": "requirements.txt",
                "description": "Install dependencies via: python -m pip install -r requirements.txt",
            }
        )

    pip_audit_exe = shutil.which("pip-audit")
    audit_json_path = reports_dir / "dependency-audit.json"
    audit_note = "pip-audit not installed"
    if run_audit and pip_audit_exe:
        audit_proc = _run_tool(
            [
                pip_audit_exe,
                "-r",
                str(req_file),
                "--progress-spinner",
                "off",
                "-f",
                "json",
                "-o",
                str(audit_json_path),
            ],
            timeout=30,
        )
        if audit_proc.returncode == 0:
            audit_note = "pip-audit reported 0 known vulnerabilities"
        elif audit_proc.returncode == 124:
            audit_note = "pip-audit timed out; verified installed package versions"
        elif not audit_json_path.exists():
            audit_note = "pip-audit skipped (offline or PyPI unreachable)"
    elif pip_audit_exe and audit_json_path.exists():
        audit_note = "parsed existing pip-audit report"

    if audit_json_path.exists():
        try:
            audit_data = json.loads(audit_json_path.read_text(encoding="utf-8"))
            vuln_count = 0
            for dep in audit_data.get("dependencies", []):
                for vuln in dep.get("vulns", []):
                    vuln_count += 1
                    findings.append(
                        {
                            "tool": "pip-audit",
                            "id": vuln.get("id", "CVE"),
                            "title": f"{dep.get('name', 'package')}=={dep.get('version', '?')}",
                            "severity": "HIGH",
                            "location": "requirements.txt",
                            "description": vuln.get("description", "Known dependency vulnerability"),
                        }
                    )
            if vuln_count > 0:
                audit_note = f"pip-audit found {vuln_count} vulnerability(s)"
        except (OSError, json.JSONDecodeError):
            pass

    status = "PASS" if not findings else "FAIL"
    optional_note = f"; optional scanners not installed yet: {', '.join(missing_optional)}" if missing_optional else ""
    details = (
        f"Verified {len(installed_versions)}/{len(declared)} packages in requirements.txt ({audit_note}{optional_note})"
    )

    payload = {
        "status": status,
        "installed": installed_versions,
        "missing_optional": missing_optional,
        "details": details,
        "findings": findings,
    }
    report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def evaluate_security_gate(
    scanners: List[Dict[str, Any]],
    builtin_findings: List[Dict[str, Any]],
    strict_tools: bool = False,
) -> Dict[str, Any]:
    """Compute overall pipeline gate decision and critical vulnerability count."""
    critical_total = sum(s["severities"].get("critical", 0) for s in scanners)
    critical_total += sum(1 for f in builtin_findings if f.get("severity") == "CRITICAL")

    high_builtin = sum(1 for f in builtin_findings if f.get("severity") == "HIGH")
    any_scanner_fail = any(s["status"] == "FAIL" for s in scanners)
    any_missing = any(s["status"] == "PENDING" for s in scanners)

    gate_passed = not any_scanner_fail and critical_total == 0 and high_builtin == 0
    if strict_tools and any_missing:
        gate_passed = False

    if not gate_passed:
        pipeline_status = "FAIL"
    elif any_missing:
        pipeline_status = "PENDING"
    else:
        pipeline_status = "PASS"

    return {
        "gate_passed": gate_passed,
        "pipeline_status": pipeline_status,
        "critical_vulnerabilities": critical_total,
    }


def build_summary_report(
    aggregate_only: bool = False,
    image_name: str = DEFAULT_DOCKER_IMAGE,
    target_url: str = DEFAULT_TARGET_URL,
    api_paths: Optional[List[str]] = None,
    allow_remote: bool = False,
    execute_trivy: bool = False,
    strict_tools: bool = False,
    skip_http_check: bool = False,
) -> Dict[str, Any]:
    """Run checks (or aggregate existing reports) and construct the dashboard summary."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    paths = api_paths or DEFAULT_API_PATHS

    ast_findings = scan_python_ast([APP_DIR, SECURITY_DIR, TESTS_DIR])
    secret_findings = scan_repo_secrets(ROOT_DIR)
    docker_findings = validate_dockerfile(ROOT_DIR / "Dockerfile")

    if aggregate_only:
        bandit_res = parse_bandit_report(REPORTS_DIR / "bandit-report.json")
        gitleaks_res = parse_gitleaks_report(REPORTS_DIR / "gitleaks-report.json")
        trivy_res = parse_trivy_report(REPORTS_DIR / "trivy-report.json")
        zap_res = parse_zap_report(REPORTS_DIR / "zap-report.json")
        dep_res = run_dependency_check(REPORTS_DIR, run_audit=False)
    else:
        bandit_res = run_bandit(REPORTS_DIR)
        gitleaks_res = run_gitleaks(REPORTS_DIR)
        trivy_res = run_trivy(REPORTS_DIR, image_name=image_name, execute_trivy=execute_trivy)
        zap_res = parse_zap_report(REPORTS_DIR / "zap-report.json")
        dep_res = run_dependency_check(REPORTS_DIR, run_audit=False)

    if skip_http_check:
        endpoint_res = {
            "status": "PENDING",
            "details": "Live endpoint check skipped prior to Stage 4 deployment",
            "findings": [],
            "endpoints": [
                {"path": p, "purpose": "Awaiting deployment", "status": "PENDING", "headersNote": "Not probed yet"}
                for p in paths
            ],
        }
    else:
        endpoint_res = check_http_endpoints(target_url, paths, allow_remote=allow_remote)

    builtin_findings = [*ast_findings, *secret_findings, *docker_findings, *dep_res["findings"], *endpoint_res["findings"]]
    builtin_counts = {
        "critical": sum(1 for f in builtin_findings if f["severity"] == "CRITICAL"),
        "high": sum(1 for f in builtin_findings if f["severity"] == "HIGH"),
        "medium": sum(1 for f in builtin_findings if f["severity"] == "MEDIUM"),
        "low": sum(1 for f in builtin_findings if f["severity"] == "LOW"),
    }
    builtin_status = "PASS" if builtin_counts["critical"] == 0 and builtin_counts["high"] == 0 else "FAIL"

    scanners = [
        {"check_type": "Python source scan", "tool": "Bandit", **bandit_res},
        {"check_type": "Secret detection", "tool": "Gitleaks", **gitleaks_res},
        {"check_type": "Docker image scan", "tool": "Trivy", **trivy_res},
        {"check_type": "Web application scan", "tool": "OWASP ZAP", **zap_res},
        {
            "check_type": "Additional Python & header checks",
            "tool": "security-checks.py",
            "status": builtin_status,
            "severities": builtin_counts,
            "findings": builtin_findings,
            "details": f"AST + secret + Dockerfile + pip check ({len(builtin_findings)} finding(s))",
        },
    ]

    gate = evaluate_security_gate(scanners, builtin_findings, strict_tools=strict_tools)
    all_findings = [
        *bandit_res["findings"],
        *gitleaks_res["findings"],
        *trivy_res["findings"],
        *zap_res["findings"],
        *builtin_findings,
    ]

    stage2_status = "FAIL" if (bandit_res["status"] == "FAIL" or gitleaks_res["status"] == "FAIL" or builtin_status == "FAIL") else (
        "PASS" if bandit_res["status"] == "PASS" and gitleaks_res["status"] == "PASS" else "PENDING"
    )
    stage3_status = "FAIL" if (dep_res["status"] == "FAIL" or trivy_res["status"] == "FAIL") else (
        "PASS" if dep_res["status"] == "PASS" and trivy_res["status"] == "PASS" else "PENDING"
    )
    stage4_status = "PASS" if endpoint_res["status"] == "PASS" else ("FAIL" if endpoint_res["status"] == "FAIL" else "PENDING")
    stage5_status = "FAIL" if zap_res["status"] == "FAIL" else (
        "PASS" if zap_res["status"] == "PASS" else "PENDING"
    )

    stages = [
        {
            "number": 1,
            "name": "Checkout Source Code",
            "tools": "Git / GitHub / Azure DevOps",
            "status": "PASS" if (ROOT_DIR / "app").exists() else "FAIL",
            "details": "Workspace source verified",
        },
        {
            "number": 2,
            "name": "Code Security Testing",
            "tools": "unittest + Bandit + Gitleaks",
            "status": stage2_status,
            "details": f"Bandit: {bandit_res['status']} | Gitleaks: {gitleaks_res['status']}",
        },
        {
            "number": 3,
            "name": "Dependency & Image Scanning",
            "tools": "pip check + Docker + Trivy",
            "status": stage3_status,
            "details": f"Deps: {dep_res['status']} | Trivy: {trivy_res['status']}",
        },
        {
            "number": 4,
            "name": "Deployment",
            "tools": "Docker + Nginx",
            "status": stage4_status,
            "details": endpoint_res["details"],
        },
        {
            "number": 5,
            "name": "Dynamic Security Testing",
            "tools": "OWASP ZAP + PowerShell",
            "status": stage5_status,
            "details": zap_res["details"],
        },
    ]

    summary_note = (
        "All executed security gates passed with 0 critical vulnerabilities."
        if gate["pipeline_status"] == "PASS"
        else (
            "Security gate blocked pipeline due to failing check or critical/high finding."
            if gate["pipeline_status"] == "FAIL"
            else "Built-in checks passed; run remaining external CLI scanners (Bandit/Gitleaks/Trivy/ZAP) for full pipeline PASS."
        )
    )

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "pipeline_status": gate["pipeline_status"],
        "gate_passed": gate["gate_passed"],
        "critical_vulnerabilities": gate["critical_vulnerabilities"],
        "summary_note": summary_note,
        "stages": stages,
        "scanners": [
            {k: v for k, v in scanner.items() if k != "findings"}
            for scanner in scanners
        ],
        "findings": all_findings,
        "local_endpoints": endpoint_res["endpoints"],
    }


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parse command-line options for security validation."""
    parser = argparse.ArgumentParser(description="DevSecOps automated security check runner")
    parser.add_argument(
        "--aggregate-reports",
        action="store_true",
        help="Aggregate existing JSON reports in reports/ without launching external scanners.",
    )
    parser.add_argument("--image", default=DEFAULT_DOCKER_IMAGE, help="Docker image name for Trivy scan")
    parser.add_argument("--run-trivy", action="store_true", help="Run Trivy against --image if installed")
    parser.add_argument("--target-url", default=DEFAULT_TARGET_URL, help="Target app base URL")
    parser.add_argument(
        "--api-paths",
        nargs="+",
        default=DEFAULT_API_PATHS,
        help="Relative API endpoints to probe on --target-url",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Explicitly allow checking a non-localhost authorized staging URL",
    )
    parser.add_argument(
        "--strict-tools",
        action="store_true",
        help="Exit non-zero if any external scanner report is still pending",
    )
    parser.add_argument(
        "--check-deps-only",
        action="store_true",
        help="Run only requirements.txt dependency validation and exit non-zero on failure",
    )
    parser.add_argument(
        "--skip-http-check",
        action="store_true",
        help="Skip probing --target-url (useful prior to deployment)",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if args.check_deps_only:
        dep_res = run_dependency_check(REPORTS_DIR, run_audit=False)
        print(f"Dependency Check: {dep_res['status']} -> {dep_res['details']}")
        return 0 if dep_res["status"] == "PASS" else 1

    summary = build_summary_report(
        aggregate_only=args.aggregate_reports,
        image_name=args.image,
        target_url=args.target_url,
        api_paths=args.api_paths,
        allow_remote=args.allow_remote,
        execute_trivy=args.run_trivy,
        strict_tools=args.strict_tools,
        skip_http_check=args.skip_http_check,
    )

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_file = REPORTS_DIR / "security-summary.json"
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"Security summary written to: {out_file}")
    print(f"Pipeline Status: {summary['pipeline_status']} | Critical: {summary['critical_vulnerabilities']} | Gate Passed: {summary['gate_passed']}")
    for scanner in summary["scanners"]:
        print(f"  - {scanner['tool']} ({scanner['check_type']}): {scanner['status']} -> {scanner['details']}")

    if not summary["gate_passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

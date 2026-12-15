"""Lightweight demo backend for the DevSecOps Security Dashboard.

Serves the static dashboard (``app/``), generated JSON reports (``reports/``),
a container/service health endpoint (``/health``), and optional local API demo
endpoints (``/users/settings/v1`` and ``/geofence/users/v1``) with strict HTTP
security headers so OWASP ZAP and local checks can verify them safely.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, send_from_directory

BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = BASE_DIR / "app"
REPORTS_DIR = BASE_DIR / "reports"

SECURITY_HEADERS: Dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    ),
    "Cache-Control": "no-store",
}


def is_safe_local_target(url: str) -> bool:
    """Return True only when ``url`` targets an authorized local loopback host."""
    parsed = urlparse(url)
    return parsed.scheme in {"http", "https"} and parsed.hostname in {
        "localhost",
        "127.0.0.1",
        "::1",
    }


def create_app(reports_dir: Path | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    resolved_reports = reports_dir or REPORTS_DIR
    flask_app = Flask(__name__, static_folder=None)

    @flask_app.after_request
    def apply_security_headers(response: Response) -> Response:
        for header_name, header_value in SECURITY_HEADERS.items():
            response.headers[header_name] = header_value
        return response

    @flask_app.get("/")
    def index() -> Response:
        return send_from_directory(APP_DIR, "index.html")

    @flask_app.get("/style.css")
    def styles() -> Response:
        return send_from_directory(APP_DIR, "style.css")

    @flask_app.get("/app.js")
    def script() -> Response:
        return send_from_directory(APP_DIR, "app.js")

    @flask_app.get("/reports/<path:filename>")
    def serve_report(filename: str) -> Response:
        return send_from_directory(resolved_reports, filename)

    @flask_app.get("/health")
    def health() -> Response:
        return jsonify(
            {
                "status": "healthy",
                "service": "devsecops-security-dashboard",
                "version": "1.0.0",
            }
        )

    @flask_app.get("/users/settings/v1")
    def users_settings_v1() -> Response:
        return jsonify(
            {
                "environment": "local-demo",
                "endpoint": "/users/settings/v1",
                "settings": {
                    "notificationsEnabled": True,
                    "securityGateMode": "strict",
                    "autoScanOnCommit": True,
                },
            }
        )

    @flask_app.get("/geofence/users/v1")
    def geofence_users_v1() -> Response:
        return jsonify(
            {
                "environment": "local-demo",
                "endpoint": "/geofence/users/v1",
                "zones": [
                    {
                        "id": "zone-lab-01",
                        "name": "DevSecOps Local Sandbox",
                        "active": True,
                    }
                ],
                "count": 1,
            }
        )

    return flask_app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("APP_HOST", "127.0.0.1")
    port = int(os.environ.get("APP_PORT", "8080"))
    app.run(host=host, port=port, debug=False)

# DevSecOps – Automated Security Testing Pipeline

A beginner-friendly, end-to-end **DevSecOps CI/CD Pipeline** project that integrates automated security scanning across source code, secrets, Python dependencies, Docker images, and a running web application before deployment.

## 1. Project Overview

Traditional CI/CD pipelines focus mainly on building, testing, and deploying code. This project embeds automated **security gates** into a 5-stage Jenkins pipeline so vulnerabilities and leaked credentials are caught and blocked before reaching production.

### Core Functionalities
1. **Source Code Security Scanning (`Bandit` + built-in AST checks):** Detects unsafe Python patterns such as `eval()`, `exec()`, `shell=True`, and insecure deserialization.
2. **Secret Detection (`Gitleaks` + regex check):** Scans source files and Git history for exposed API keys, passwords, and private keys.
3. **Dependency Vulnerability Check (`pip check` / `pip-audit`):** Verifies Python packages in `requirements.txt`.
4. **Docker Image Security Scanning (`Trivy`):** Scans the built Nginx container image for OS and package CVEs.
5. **Web Application Security Testing (`OWASP ZAP` + PowerShell):** Tests the running application on `localhost` for missing security headers and baseline vulnerabilities.
6. **Automated Security Reports & Dashboard:** Aggregates scan outputs into `reports/security-summary.json`, renders them in the DevSecOps Security Dashboard (`app/index.html`), and fails the pipeline if a security gate is violated.

---

## 2. CI/CD Pipeline Architecture

```text
Developer (VS Code + Git)
   └──► GitHub / Azure DevOps
           └──► Jenkins 5-Stage Pipeline
                   ├── Stage 1: Checkout Source Code
                   ├── Stage 2: Code Security Testing (unittest + Bandit + Gitleaks)
                   ├── Stage 3: Dependency & Image Scanning (pip check + Docker build + Trivy)
                   ├── Stage 4: Deployment (Docker + Nginx on localhost:8080)
                   └── Stage 5: Dynamic Security Testing (OWASP ZAP + PowerShell health check)
```

### Security Gate Policy
The pipeline blocks deployment (`exit code 1`) when any of the following fail:
- **Critical vulnerabilities > 0** (from Trivy or secret scanners)
- **Exposed secrets > 0** (from Gitleaks or built-in secret validation)
- **High-severity SAST issues > 0** (from Bandit or AST validation)
- **Unit tests fail** (`unittest`)

---

## 3. Project Folder Structure

```text
DevopsPro/
├── app/
│   ├── index.html          # Security Dashboard webpage
│   ├── style.css           # Dashboard styling (dark/light themes)
│   ├── app.js              # Loads reports/security-summary.json & checks local endpoints
│   └── demo_api.py         # Local Flask demo server + /health + sample API routes
├── tests/
│   └── test_app.py         # Automated Python unit tests
├── security/
│   └── security-checks.py  # Built-in SAST/secret/header validator + report aggregator
├── reports/                # Generated JSON & HTML security reports
├── requirements.txt        # Python dependencies
├── Dockerfile              # Hardened Nginx container image
├── nginx.conf              # Nginx config with security headers & local demo routes
├── Jenkinsfile             # 5-stage Jenkins declarative pipeline
├── .gitleaks.toml          # Gitleaks rules & report allowlist
├── .trivyignore            # Template for documented Trivy CVE exceptions
├── .gitignore              # Git exclusions
└── README.md               # Project documentation
```

---

## 4. Quick Start on Windows (Local Verification)

### Step A: Run Automated Unit Tests
```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

### Step B: Run Local Security Checks
```powershell
python security/security-checks.py
```
This writes `reports/security-summary.json` and prints a pass/fail summary for all scanners.

### Step C: Launch the Security Dashboard Locally (Python)
```powershell
python app/demo_api.py
```
Open **`http://127.0.0.1:8080`** in your browser. Click **Refresh Reports** to view `reports/security-summary.json`, or **Check Local Endpoints** to test `/health`, `/users/settings/v1`, and `/geofence/users/v1` live.

> **Offline file fallback:** If you open `app/index.html` directly via `file://`, use the **Load Summary JSON** button in the top bar to select `reports/security-summary.json`.

---

## 5. Installing & Running the Full Security Scanners

Install Python scanners:
```powershell
python -m pip install -r requirements.txt
```

Install CLI tools on Windows (using Chocolatey as Administrator, or run via Docker in Jenkins):
```powershell
choco install gitleaks trivy -y
```

Run each scanner manually:
```powershell
# 1. Bandit (Python SAST)
python -m bandit -r app security tests -f json -o reports/bandit-report.json

# 2. Gitleaks (Secret Detection)
gitleaks detect --source . --config .gitleaks.toml --report-format json --report-path reports/gitleaks-report.json

# 3. Build Docker Image + Run Trivy
docker build -t devsecops-security-dashboard:latest .
trivy image --ignorefile .trivyignore --format json --output reports/trivy-report.json devsecops-security-dashboard:latest

# 4. Deploy with Docker + Nginx
docker run -d --name devsecops-app -p 8080:80 devsecops-security-dashboard:latest

# 5. PowerShell Health Check
Invoke-WebRequest -Uri "http://localhost:8080/health" -UseBasicParsing

# 6. OWASP ZAP Baseline Scan (via Docker)
docker run --rm -v "${PWD}/reports:/zap/wrk" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:8080 -J zap-report.json -r zap-report.html -I

# 7. Aggregate All Reports for the Dashboard
python security/security-checks.py --aggregate-reports --target-url http://127.0.0.1:8080
docker cp reports/security-summary.json devsecops-app:/usr/share/nginx/html/reports/security-summary.json
```

---

## 6. GitHub & Azure DevOps Integration

### Option A: GitHub
1. Initialize Git and push to GitHub:
   ```powershell
   git init
   git add .
   git commit -m "Initial DevSecOps automated security pipeline"
   git branch -M main
   git remote add origin https://github.com/<your-username>/<your-repo>.git
   git push -u origin main
   ```
2. In Jenkins, create a **Pipeline** job (`Pipeline script from SCM` -> `Git`), enter your GitHub repository URL, and set Script Path to `Jenkinsfile`.

### Option B: Azure DevOps
- **Important:** A pull request link such as `https://dev.azure.com/<org>/<project>/_git/<repo>/pullrequest/<id>` is a **web page**, not a Git clone URL.
- In Azure Repos, click **Clone** to copy the actual repository URL, for example:
  `https://dev.azure.com/<org>/<project>/_git/<repo>`
- Configure that clone URL plus a Personal Access Token (PAT) in **Jenkins Credentials**, and select `Azure DevOps` in the `GIT_PROVIDER` build parameter.

---

## 7. Optional API Security Testing Module (`/users/settings/v1` & `/geofence/users/v1`)

1. **Local Safe Testing (Default):**
   Both `app/demo_api.py` and `nginx.conf` expose safe mock endpoints at `/users/settings/v1` and `/geofence/users/v1` on `localhost:8080` so you can demonstrate API security header validation without touching external systems.
2. **Authorized Staging Testing:**
   Only scan external or staging API environments where you have explicit written permission. When authorized, pass the staging base URL explicitly:
   ```powershell
   python security/security-checks.py --target-url https://your-authorized-staging-url --api-paths /users/settings/v1 /geofence/users/v1 --allow-remote
   ```
   Without `--allow-remote`, `security-checks.py` automatically blocks scanning non-localhost URLs as a safety guard.

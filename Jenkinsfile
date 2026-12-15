pipeline {
    agent any

    parameters {
        choice(
            name: 'GIT_PROVIDER',
            choices: ['GitHub', 'Azure DevOps'],
            description: 'Source repository provider configured for this Jenkins job'
        )
        string(
            name: 'APP_PORT',
            defaultValue: '8081',
            description: 'Localhost port for Nginx + Docker deployment (use 8081 when Jenkins runs on 8080)'
        )
        string(
            name: 'IMAGE_NAME',
            defaultValue: 'devsecops-security-dashboard',
            description: 'Docker image name'
        )
        string(
            name: 'AUTHORIZED_API_BASE_URL',
            defaultValue: '',
            description: 'Optional authorized dev/staging base URL for /users/settings/v1 and /geofence/users/v1 (leave blank for localhost)'
        )
    }

    environment {
        CONTAINER_NAME = 'devsecops-app'
        DOCKER_TAG = "${params.IMAGE_NAME}:${env.BUILD_NUMBER}"
        DOCKER_LATEST = "${params.IMAGE_NAME}:latest"
    }

    stages {
        stage('Stage 1 - Checkout Source Code') {
            steps {
                checkout scm
                powershell '''
                    . ./security/jenkins-env.ps1
                    New-Item -ItemType Directory -Path "reports" -Force | Out-Null
                    Remove-Item "reports/stage4-deployed.flag" -ErrorAction SilentlyContinue
                    Write-Host "Provider: $env:GIT_PROVIDER | Branch: $env:BRANCH_NAME | Build: $env:BUILD_NUMBER"
                    git status --short
                '''
            }
        }

        stage('Stage 2 - Code Security Testing') {
            steps {
                powershell '''
                    . ./security/jenkins-env.ps1

                    Write-Host "=== Running Python Unit Tests ==="
                    python -m unittest discover -s tests -p "test_*.py" -v
                    Assert-Ok "Python unit tests"

                    Write-Host "=== Running Bandit Source Code SAST ==="
                    python -m pip install -q -r requirements.txt
                    Assert-Ok "pip install requirements.txt"
                    python -m bandit -r app security tests -f json -o reports/bandit-report.json
                    Assert-Ok "Bandit JSON report"
                    python -m bandit -r app security tests -lll -iii
                    Assert-Ok "Bandit High/Critical gate"

                    Write-Host "=== Running Gitleaks Secret Detection ==="
                    $ws = (Get-Location).Path
                    if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
                        gitleaks detect --source . --config .gitleaks.toml --report-format json --report-path reports/gitleaks-report.json --exit-code 1
                        Assert-Ok "Gitleaks secret scan"
                    } else {
                        Write-Host "Gitleaks CLI not found on PATH; running via Docker image..."
                        Initialize-DockerCli
                        docker run --rm -v "${ws}:/repo" zricethezav/gitleaks:latest detect --source=/repo --config=/repo/.gitleaks.toml --report-format=json --report-path=/repo/reports/gitleaks-report.json --exit-code 1
                        Assert-Ok "Gitleaks Docker scan"
                    }

                    Write-Host "=== Running Additional Security Validation ==="
                    python security/security-checks.py --aggregate-reports --skip-http-check
                    Assert-Ok "Additional security validation"
                '''
            }
        }

        stage('Stage 3 - Dependency and Image Scanning') {
            steps {
                powershell '''
                    . ./security/jenkins-env.ps1
                    $ws = (Get-Location).Path

                    Write-Host "=== Checking Python Dependencies ==="
                    python security/security-checks.py --check-deps-only
                    Assert-Ok "Python dependency verification"

                    Initialize-DockerCli

                    Write-Host "=== Building Docker Image ==="
                    docker build -t "$env:DOCKER_TAG" -t "$env:DOCKER_LATEST" .
                    Assert-Ok "Docker build"

                    Write-Host "=== Running Trivy Container Vulnerability Scan ==="
                    if (Get-Command trivy -ErrorAction SilentlyContinue) {
                        trivy image --ignorefile .trivyignore --format json --output reports/trivy-report.json "$env:DOCKER_LATEST"
                        Assert-Ok "Trivy JSON scan"
                        trivy image --ignorefile .trivyignore --severity CRITICAL --exit-code 1 "$env:DOCKER_LATEST"
                        Assert-Ok "Trivy Critical CVE gate"
                    } else {
                        Write-Host "Trivy CLI not found on PATH; running via Docker image..."
                        docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v "${ws}:/work" aquasec/trivy:latest image --ignorefile /work/.trivyignore --format json --output /work/reports/trivy-report.json "$env:DOCKER_LATEST"
                        Assert-Ok "Trivy Docker JSON scan"
                        docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v "${ws}:/work" aquasec/trivy:latest image --ignorefile /work/.trivyignore --severity CRITICAL --exit-code 1 "$env:DOCKER_LATEST"
                        Assert-Ok "Trivy Critical CVE gate"
                    }
                '''
            }
        }

        stage('Stage 4 - Deployment') {
            steps {
                powershell '''
                    . ./security/jenkins-env.ps1
                    Initialize-DockerCli

                    $existing = docker ps -aq -f "name=$env:CONTAINER_NAME"
                    if ($existing) {
                        docker rm -f "$env:CONTAINER_NAME" | Out-Null
                    }
                    docker run -d --name "$env:CONTAINER_NAME" -p "$($env:APP_PORT):80" "$env:DOCKER_LATEST"
                    Assert-Ok "Docker container start"
                    Start-Sleep -Seconds 3
                    docker cp reports/. "$($env:CONTAINER_NAME):/usr/share/nginx/html/reports/"
                    Assert-Ok "Copy reports into container"
                    New-Item -ItemType File -Path "reports/stage4-deployed.flag" -Force | Out-Null
                '''
            }
        }

        stage('Stage 5 - Dynamic Security Testing') {
            steps {
                powershell '''
                    . ./security/jenkins-env.ps1
                    Initialize-DockerCli

                    $baseUrl = "http://127.0.0.1:$env:APP_PORT"
                    $ws = (Get-Location).Path

                    Write-Host "=== PowerShell Deployment Health & Header Check ==="
                    $endpoints = @("/", "/health", "/users/settings/v1", "/geofence/users/v1")
                    foreach ($ep in $endpoints) {
                        $resp = Invoke-WebRequest -Uri "$baseUrl$ep" -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
                        if ($resp.StatusCode -ne 200) {
                            throw "Health check failed for $baseUrl$ep with status $($resp.StatusCode)"
                        }
                        Write-Host "OK ($($resp.StatusCode)): $ep"
                    }

                    Write-Host "=== Running OWASP ZAP Baseline Scan ==="
                    $zapTarget = "http://host.docker.internal:$env:APP_PORT"
                    docker run --rm -v "${ws}/reports:/zap/wrk" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t "$zapTarget" -J zap-report.json -r zap-report.html -I
                    Assert-Ok "OWASP ZAP baseline scan"

                    Write-Host "=== Generating Final Aggregated Security Summary ==="
                    python security/security-checks.py --aggregate-reports --target-url "$baseUrl"
                    Assert-Ok "Final security gate evaluation"
                    docker cp reports/security-summary.json "$($env:CONTAINER_NAME):/usr/share/nginx/html/reports/security-summary.json"
                    Assert-Ok "Update dashboard summary in container"

                    if ($env:AUTHORIZED_API_BASE_URL) {
                        Write-Host "=== Running Authorized Staging API Header Check ==="
                        python security/security-checks.py --aggregate-reports --target-url "$env:AUTHORIZED_API_BASE_URL" --api-paths /users/settings/v1 /geofence/users/v1 --allow-remote
                        Assert-Ok "Authorized API header check"
                    }
                '''
            }
        }
    }

    post {
        always {
            powershell '''
                $ErrorActionPreference = "Continue"
                if (Test-Path "security/jenkins-env.ps1") { . ./security/jenkins-env.ps1 }
                if (Test-Path "security/security-checks.py") {
                    if (Test-Path "reports/stage4-deployed.flag") {
                        python security/security-checks.py --aggregate-reports --target-url "http://127.0.0.1:$($env:APP_PORT)"
                    } else {
                        python security/security-checks.py --aggregate-reports --skip-http-check
                    }
                }
            '''
            archiveArtifacts artifacts: 'reports/**/*', allowEmptyArchive: true
        }
        success {
            echo "DevSecOps pipeline PASSED. Dashboard available at http://localhost:${params.APP_PORT}"
        }
        failure {
            echo "DevSecOps pipeline BLOCKED by failed test or security gate. Inspect archived reports."
        }
    }
}

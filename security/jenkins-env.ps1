$ErrorActionPreference = "Continue"

if (-not $env:APP_PORT) {
    $env:APP_PORT = "8081"
}

function Assert-Ok {
    param([string]$StepName)
    if ($LASTEXITCODE -ne 0) {
        throw "$StepName failed with exit code $LASTEXITCODE"
    }
}

function Initialize-DockerCli {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        $candidates = @(
            "C:\Program Files\Docker\Docker\resources\bin",
            "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
        )
        $userBins = Get-ChildItem "C:\Users\*\AppData\Local\Programs\DockerDesktop\resources\bin" -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty FullName
        foreach ($dir in ($candidates + $userBins)) {
            if ($dir -and (Test-Path (Join-Path $dir "docker.exe"))) {
                $env:PATH = "$dir;$env:PATH"
                break
            }
        }
    }

    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "docker.exe was not found on PATH or standard Docker Desktop locations."
    }

    if ($env:WORKSPACE) {
        $env:DOCKER_CONFIG = Join-Path $env:WORKSPACE ".docker"
        New-Item -ItemType Directory -Path $env:DOCKER_CONFIG -Force | Out-Null
    }

    docker info --format "{{.ServerVersion}}" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Desktop daemon is unreachable from Jenkins. Ensure Docker Desktop is running; if Jenkins runs as LocalSystem and gets pipe permission denied, change the Jenkins service Log On user to your Windows account in services.msc."
    }
}

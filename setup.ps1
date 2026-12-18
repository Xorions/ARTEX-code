$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $repoRoot
try {
    foreach ($tool in @("docker", "uv")) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "Required command '$tool' was not found in PATH. Install Docker Desktop and uv first."
        }
    }

    & docker info --format '{{.ServerVersion}}' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker CLI is installed but the Docker daemon is unavailable. Start Docker Desktop and retry."
    }

    & uv run python -m src.main --init
    if ($LASTEXITCODE -ne 0) {
        throw "ARTEX-code initialization failed with exit code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
}

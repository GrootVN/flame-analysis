param([switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw 'Install Docker Desktop and start its Linux container engine first.'
    }
    try { $engine = & docker version --format '{{.Server.Version}}' 2>$null }
    catch { throw 'Start Docker Desktop, wait for the engine to be ready, and run this script again.' }
    if ($LASTEXITCODE -ne 0) { throw 'Start Docker Desktop and wait for the engine to be ready.' }
    if ([int]($engine.Split('.')[0]) -lt 26) { throw 'Update Docker Desktop: Docker Engine 26 or newer is required.' }
    $osType = & docker info --format '{{.OSType}}'
    if ($osType -ne 'linux') { throw 'Switch Docker Desktop to Linux containers.' }
    & docker compose version
    if ($LASTEXITCODE -ne 0) { throw 'Install/update the Docker Compose plugin.' }

    $envPath = Join-Path $PSScriptRoot '.env'
    $settings = if (Test-Path $envPath) { [IO.File]::ReadAllText($envPath) } else { '' }
    if (-not $env:FLAME_ACCESS_TOKEN -and $settings -notmatch '(?m)^\s*FLAME_ACCESS_TOKEN\s*=\s*\S.*$') {
        if ($settings -match '(?m)^\s*FLAME_ACCESS_TOKEN\s*=\s*$') {
            throw 'Remove the empty FLAME_ACCESS_TOKEN line from .env and run this script again.'
        }
        $bytes = New-Object byte[] 32
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($bytes) } finally { $random.Dispose() }
        $token = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
        $settings = $settings.TrimEnd() + "`nFLAME_ACCESS_TOKEN=$token`n"
        [IO.File]::WriteAllText($envPath, $settings, (New-Object Text.UTF8Encoding $false))
    }
    Write-Host 'Building the application and scanners. The first build can take several minutes.'
    & docker compose --profile build build
    if ($LASTEXITCODE -ne 0) { throw 'Docker build failed. Read the error above and try again.' }
    $socketGroup = & docker compose run --rm --no-deps --entrypoint python worker -m flame.healthcheck docker-gid
    if ($LASTEXITCODE -ne 0 -or "$socketGroup".Trim() -notmatch '^\d+$') { throw 'Could not determine the Docker socket group.' }
    $env:FLAME_DOCKER_GID = "$socketGroup".Trim()
    $settings = if (Test-Path $envPath) { [IO.File]::ReadAllText($envPath) } else { '' }
    if ($settings -match '(?m)^\s*FLAME_DOCKER_GID\s*=.*$') {
        $settings = [regex]::Replace($settings, '(?m)^\s*FLAME_DOCKER_GID\s*=.*$', "FLAME_DOCKER_GID=$env:FLAME_DOCKER_GID")
    } else { $settings = $settings.TrimEnd() + "`nFLAME_DOCKER_GID=$env:FLAME_DOCKER_GID`n" }
    [IO.File]::WriteAllText($envPath, $settings, (New-Object Text.UTF8Encoding $false))
    & docker compose stop flame worker
    if ($LASTEXITCODE -ne 0) { throw 'Could not stop services for the data migration.' }
    & docker compose run --rm --no-deps data-init
    if ($LASTEXITCODE -ne 0) { throw 'Data initialization failed; existing history was preserved.' }
    & docker compose up -d --no-deps --wait worker
    if ($LASTEXITCODE -ne 0) { throw 'Scanner worker did not start. Run: docker compose logs worker' }
    & docker compose up -d --no-deps --wait flame
    if ($LASTEXITCODE -ne 0) { throw 'FLAME did not start. Run: docker compose logs flame' }
    $binding = & docker compose port flame 3000
    if ($LASTEXITCODE -ne 0) { throw 'Could not find the local FLAME port.' }
    $url = 'http://' + $binding.Trim()
    Write-Host "FLAME is running at $url"
    if ($env:FLAME_ACCESS_TOKEN) { Write-Host "Workspace access token: $env:FLAME_ACCESS_TOKEN" }
    else { Write-Host 'Your workspace access token is in .env (FLAME_ACCESS_TOKEN).' }
    Write-Host 'Stop: docker compose stop flame worker | Restart: docker compose up -d flame'
    if (-not $NoBrowser) { Start-Process $url }
} finally { Pop-Location }

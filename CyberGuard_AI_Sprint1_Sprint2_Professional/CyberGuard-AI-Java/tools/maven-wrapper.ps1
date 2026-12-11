param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$MavenArguments
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# This project requires JDK 21 because pom.xml compiles with --release 21.
if (-not (Get-Command javac -ErrorAction SilentlyContinue)) {
    Write-Host 'ERROR: JDK 21 is not installed or javac is not on PATH.' -ForegroundColor Red
    Write-Host 'Install a 64-bit JDK 21, reopen PowerShell, then run this command again.'
    Write-Host 'Official options: https://adoptium.net/temurin/releases/?version=21'
    exit 2
}

$javacVersion = (& javac -version 2>&1 | Out-String).Trim()
if ($javacVersion -notmatch 'javac\s+(\d+)') {
    Write-Host "Could not read Java compiler version: $javacVersion" -ForegroundColor Red
    exit 2
}
$javaMajor = [int]$Matches[1]
if ($javaMajor -lt 21) {
    Write-Host "ERROR: Found $javacVersion. JDK 21 or later is required." -ForegroundColor Red
    Write-Host 'Install JDK 21: https://adoptium.net/temurin/releases/?version=21'
    exit 2
}

$mavenVersion = '3.10.2'
$toolsRoot = Join-Path $env:LOCALAPPDATA 'CyberGuardAI\tools'
$mavenHome = Join-Path $toolsRoot "apache-maven-$mavenVersion"
$mavenCmd = Join-Path $mavenHome 'bin\mvn.cmd'

if (-not (Test-Path $mavenCmd)) {
    New-Item -ItemType Directory -Force -Path $toolsRoot | Out-Null
    $zipPath = Join-Path $toolsRoot "apache-maven-$mavenVersion-bin.zip"
    $urls = @(
        "https://dlcdn.apache.org/maven/maven-3/$mavenVersion/binaries/apache-maven-$mavenVersion-bin.zip",
        "https://archive.apache.org/dist/maven/maven-3/$mavenVersion/binaries/apache-maven-$mavenVersion-bin.zip"
    )
    $downloaded = $false
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    foreach ($url in $urls) {
        try {
            Write-Host "Downloading Apache Maven $mavenVersion ..." -ForegroundColor Cyan
            Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing
            if ((Get-Item $zipPath).Length -gt 1000000) {
                $downloaded = $true
                break
            }
        }
        catch {
            Write-Host "Download attempt failed: $url" -ForegroundColor Yellow
        }
    }
    if (-not $downloaded) {
        Write-Host 'ERROR: Could not download Maven. Check your internet connection and try again.' -ForegroundColor Red
        exit 3
    }
    Expand-Archive -LiteralPath $zipPath -DestinationPath $toolsRoot -Force
    Remove-Item $zipPath -Force
}

if (-not (Test-Path $mavenCmd)) {
    Write-Host "ERROR: Maven was not found after extraction: $mavenCmd" -ForegroundColor Red
    exit 3
}

Write-Host "Using $javacVersion" -ForegroundColor Green
Write-Host "Using Apache Maven $mavenVersion (stored locally; no PATH change required)" -ForegroundColor Green
if (-not $MavenArguments -or $MavenArguments.Count -eq 0) {
    $MavenArguments = @('--version')
}
& $mavenCmd @MavenArguments
exit $LASTEXITCODE

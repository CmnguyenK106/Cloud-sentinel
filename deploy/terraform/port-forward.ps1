param(
  [string] $Target = "",
  [string] $Region = "ap-southeast-1",
  [int] $LocalPort = 8501
)

$ErrorActionPreference = "Stop"

if (-not $Target) {
  try {
    $Target = (& terraform "-chdir=$PSScriptRoot" output -raw instance_id 2>$null)
  } catch {
    $Target = ""
  }
}

if (-not $Target) {
  throw "No target instance. Pass -Target <instance-id>, or run this from deploy/terraform with Terraform state present."
}

$pluginDir = "C:\Program Files\Amazon\SessionManagerPlugin\bin"
if (Test-Path $pluginDir) {
  $env:PATH = "$pluginDir;$env:PATH"
}

$credentials = aws configure export-credentials --format process | ConvertFrom-Json
if (-not $credentials.AccessKeyId -or -not $credentials.SecretAccessKey) {
  throw "No AWS credentials. Run 'aws login' first."
}

$env:AWS_ACCESS_KEY_ID = $credentials.AccessKeyId
$env:AWS_SECRET_ACCESS_KEY = $credentials.SecretAccessKey
$env:AWS_SESSION_TOKEN = $credentials.SessionToken

if (-not (Get-Command session-manager-plugin -ErrorAction SilentlyContinue)) {
  throw "Session Manager Plugin is not installed."
}

$payload = @{
  Target       = $Target
  DocumentName = "AWS-StartPortForwardingSession"
  Parameters   = @{
    portNumber      = @("8501")
    localPortNumber = @("$LocalPort")
  }
} | ConvertTo-Json -Depth 6 -Compress

$jsonPath = Join-Path $env:TEMP "cloud-sentinel-ssm-session.json"
[System.IO.File]::WriteAllText($jsonPath, $payload, (New-Object System.Text.UTF8Encoding($false)))
$jsonUri = "file://" + $jsonPath.Replace("\", "/")

Write-Host "Forwarding local port $LocalPort to instance $Target port 8501..."
Write-Host "Open http://127.0.0.1:$LocalPort after the session starts."

aws ssm start-session --region $Region --cli-input-json $jsonUri

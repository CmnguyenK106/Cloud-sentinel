$ErrorActionPreference = "Stop"

$TerraformArgs = @($args)

$credentials = aws configure export-credentials --format process | ConvertFrom-Json
if (-not $credentials.AccessKeyId -or -not $credentials.SecretAccessKey) {
  throw "No AWS credentials. Run 'aws login' first."
}

$env:AWS_ACCESS_KEY_ID = $credentials.AccessKeyId
$env:AWS_SECRET_ACCESS_KEY = $credentials.SecretAccessKey
$env:AWS_SESSION_TOKEN = $credentials.SessionToken
if (-not $TerraformArgs -or $TerraformArgs.Count -eq 0) {
  $TerraformArgs = @("plan")
}

& terraform @TerraformArgs
exit $LASTEXITCODE

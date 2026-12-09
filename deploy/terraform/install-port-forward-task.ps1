param(
  [string] $Target = "",
  [string] $Region = "ap-southeast-1",
  [int] $LocalPort = 8501
)

# Registers a Scheduled Task that keeps the SSM port-forward tunnel alive.
# The task survives the terminal that started it, so the dashboard stays up.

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

$taskName = "CloudSentinelPortForward-$LocalPort"
$scriptPath = Join-Path $PSScriptRoot "port-forward.ps1"

if (-not (Test-Path $scriptPath)) {
  throw "port-forward.ps1 not found at $scriptPath"
}

$hostExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -Target $Target -Region $Region -LocalPort $LocalPort"

$action = New-ScheduledTaskAction -Execute $hostExe -Argument $arguments

# Retrigger every 2 minutes. While a tunnel is alive the trigger is ignored,
# so this only restarts the tunnel after it exits.
$repeatStart = (Get-Date).AddMinutes(1)
$retry = New-ScheduledTaskTrigger -Once -At $repeatStart `
  -RepetitionInterval (New-TimeSpan -Minutes 2) `
  -RepetitionDuration (New-TimeSpan -Days 3650)
$retry.Repetition.StopAtDurationEnd = $false

# Also reconnect after a reboot or a fresh logon.
$logon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"

$principal = New-ScheduledTaskPrincipal `
  -UserId "$env:USERDOMAIN\$env:USERNAME" `
  -LogonType Interactive `
  -RunLevel Limited

$settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -MultipleInstances IgnoreNew `
  -StartWhenAvailable `
  -RestartCount 3 `
  -RestartInterval (New-TimeSpan -Minutes 1) `
  -ExecutionTimeLimit ([TimeSpan]::Zero)
$settings.IdleSettings.StopOnIdleEnd = $false

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask `
  -TaskName $taskName `
  -Action $action `
  -Trigger @($retry, $logon) `
  -Principal $principal `
  -Settings $settings `
  -Description "Cloud Sentinel dashboard tunnel: localhost:$LocalPort to $Target port 8501" | Out-Null

Write-Host "Task '$taskName' registered."
Write-Host "Open http://127.0.0.1:$LocalPort"
Write-Host ""
Write-Host "Status:  Get-ScheduledTask -TaskName '$taskName' | Get-ScheduledTaskInfo"
Write-Host "Stop:    Stop-ScheduledTask -TaskName '$taskName'"
Write-Host "Remove:  Unregister-ScheduledTask -TaskName '$taskName' -Confirm:`$false"

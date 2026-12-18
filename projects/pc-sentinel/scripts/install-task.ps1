<#
.SYNOPSIS
  Starts PC Sentinel automatically when you sign in to Windows.

.DESCRIPTION
  Creates a scheduled task for the current user only (no admin rights needed).
  It runs `pythonw -m pc_sentinel run` with your settings file, hidden, and
  restarts it if it stops. Remove it again with -Remove.

.EXAMPLE
  .\install-task.ps1 -Config D:\pc-sentinel\sentinel.toml
  .\install-task.ps1 -Remove
#>
param(
    [string]$Config = (Join-Path (Split-Path $PSScriptRoot) 'sentinel.toml'),
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$name = 'PC Sentinel'

if ($Remove) {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    Write-Host "Removed the '$name' task."
    return
}

$Config = (Resolve-Path $Config).Path
$pythonw = (Get-Command pythonw.exe).Source
$src = Join-Path (Split-Path $PSScriptRoot) 'src'

$action = New-ScheduledTaskAction -Execute $pythonw -Argument "-m pc_sentinel -c `"$Config`" run" -WorkingDirectory $src
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5)
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $name
Write-Host "PC Sentinel now starts when you sign in, using $Config"
Write-Host "Log: next to the settings file (sentinel.log). Remove with: .\install-task.ps1 -Remove"

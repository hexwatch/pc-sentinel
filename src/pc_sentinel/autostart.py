"""`pc-sentinel install` / `uninstall`: start watching at every sign-in.

Uses a scheduled task for the current user only, which needs no admin rights,
runs hidden, and restarts PC Sentinel if it ever stops. Values go to
PowerShell through environment variables, never pasted into the script, so
odd characters in a path can't turn into commands.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

TASK_NAME = "PC Sentinel"

REGISTER = r"""
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $env:PCS_EXE -Argument $env:PCS_ARGS -WorkingDirectory $env:PCS_DIR
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
  -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $env:PCS_TASK -Action $action -Trigger $trigger -Settings $settings `
  -Principal $principal -Force | Out-Null
if ($env:PCS_START -eq '1') { Start-ScheduledTask -TaskName $env:PCS_TASK }
"""

UNREGISTER = r"""
$ErrorActionPreference = 'Stop'
if (Get-ScheduledTask -TaskName $env:PCS_TASK -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $env:PCS_TASK -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $env:PCS_TASK -Confirm:$false
  'removed'
} else { 'absent' }
"""

QUERY = r"""
$t = Get-ScheduledTask -TaskName $env:PCS_TASK -ErrorAction SilentlyContinue
if ($t) { $a = $t.Actions[0]; "$($t.State)|$($a.Execute)|$($a.Arguments)" }
"""


def launch_command(config_path: Path) -> tuple[str, str, str]:
    """(program, arguments, working dir) that runs `run` with no console window."""
    cfg = str(config_path.resolve())
    if getattr(sys, "frozen", False):  # the downloadable .exe
        here = Path(sys.executable).parent
        background = here / "pc-sentinel-background.exe"
        exe = background if background.exists() else Path(sys.executable)
        return str(exe), f'-c "{cfg}" run', str(here)
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = pythonw if pythonw.exists() else Path(sys.executable)
    return str(exe), f'-m pc_sentinel -c "{cfg}" run', str(Path(cfg).parent)


def _ps(script: str, env: dict) -> str:
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, timeout=60, env={**os.environ, **env}, creationflags=0x08000000)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError(err[0] if err else f"PowerShell exit code {proc.returncode}")
    return proc.stdout.decode("utf-8", "replace").strip()


def install(config_path: Path, start: bool = True, task: str = TASK_NAME) -> tuple[str, str]:
    exe, args, wd = launch_command(config_path)
    _ps(REGISTER, {"PCS_EXE": exe, "PCS_ARGS": args, "PCS_DIR": wd, "PCS_TASK": task,
                   "PCS_START": "1" if start else "0"})
    return exe, args


def uninstall(task: str = TASK_NAME) -> bool:
    return _ps(UNREGISTER, {"PCS_TASK": task}) == "removed"


def status(task: str = TASK_NAME) -> dict | None:
    out = _ps(QUERY, {"PCS_TASK": task})
    if not out:
        return None
    state, exe, args = (out.split("|", 2) + ["", ""])[:3]
    return {"state": state, "exe": exe, "args": args}

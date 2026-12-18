"""The checks. Each one looks at one part of the PC and returns findings.

Parsing is kept separate from collection (the `evaluate_*` / `parse_*`
functions take plain data) so the logic can be tested on any machine.
"""
from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from typing import Callable

from . import winapi
from .config import Config
from .models import CONDITION, EVENT, Finding, Severity

GB = 1024 ** 3


class Context:
    """What a check may need besides the config: the time of the last event scan."""

    def __init__(self, cfg: Config, last_event_scan: datetime | None, now: datetime | None = None):
        self.cfg = cfg
        self.now = now or datetime.now(timezone.utc)
        self.last_event_scan = last_event_scan


# ======================================================================= disk

def evaluate_disk(root: str, total: int, free: int, cfg: Config) -> Finding | None:
    t = cfg.thresholds
    pct = free * 100.0 / total if total else 100.0
    free_gb = free / GB
    drive = root.rstrip("\\")
    if pct < t.disk_critical_free_percent or free_gb < t.disk_min_free_gb:
        sev = Severity.CRITICAL
    elif pct < t.disk_warn_free_percent:
        sev = Severity.WARNING
    else:
        return None
    return Finding(
        key=f"disk:{drive}", check="disk", severity=sev,
        title=f"Drive {drive} is almost full ({free_gb:.1f} GB free, {pct:.0f}%)",
        detail=f"{drive} has {free_gb:.1f} GB free of {total / GB:.0f} GB.",
        advice="Empty the Recycle Bin, run Disk Cleanup or Storage Sense, or move large files off this drive. "
               "Windows gets slow and updates fail when the system drive is nearly full.",
        data={"drive": drive, "free_gb": round(free_gb, 2), "free_percent": round(pct, 1)})


def check_disk(ctx: Context) -> list[Finding]:
    out = []
    for root in winapi.fixed_drives():
        try:
            u = shutil.disk_usage(root)
        except OSError:
            continue
        f = evaluate_disk(root, u.total, u.free, ctx.cfg)
        if f:
            out.append(f)
    return out


# ===================================================================== memory

def top_processes(by: str = "memory", count: int = 3) -> list[dict]:
    if by == "cpu":
        script = ("Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | "
                  "Where-Object { $_.Name -notin '_Total','Idle' } | Sort-Object PercentProcessorTime -Descending | "
                  f"Select-Object -First {count} @{{n='name';e={{$_.Name}}}}, "
                  "@{n='cpu';e={[math]::Round($_.PercentProcessorTime / [Environment]::ProcessorCount, 1)}} | "
                  "ConvertTo-Json -Compress")
    else:
        script = ("Get-Process | Sort-Object WorkingSet64 -Descending | "
                  f"Select-Object -First {count} @{{n='name';e={{$_.ProcessName}}}}, "
                  "@{n='mb';e={[int]($_.WorkingSet64/1MB)}} | ConvertTo-Json -Compress")
    try:
        return winapi.as_list(winapi.powershell_json(script, timeout=30))
    except Exception:
        return []


def _who(procs: list[dict], unit: str) -> str:
    if not procs:
        return ""
    if unit == "mb":
        return "Biggest users: " + ", ".join(f"{p['name']} ({p['mb']} MB)" for p in procs)
    return "Busiest: " + ", ".join(f"{p['name']} ({p['cpu']}%)" for p in procs)


def evaluate_memory(percent: float, available_bytes: int, cfg: Config) -> Finding | None:
    t = cfg.thresholds
    if percent >= t.memory_critical_percent:
        sev = Severity.CRITICAL
    elif percent >= t.memory_warn_percent:
        sev = Severity.WARNING
    else:
        return None
    return Finding(
        key="memory", check="memory", severity=sev, sustain=True,
        title=f"Memory is {percent:.0f}% full",
        detail=f"Only {available_bytes / GB:.1f} GB of RAM is free.",
        advice="Close programs you are not using. If one program keeps growing, it may have a memory leak; restart it.",
        data={"percent": percent})


def check_memory(ctx: Context) -> list[Finding]:
    m = winapi.memory_status()
    f = evaluate_memory(m["percent"], m["available"], ctx.cfg)
    if f:
        who = _who(top_processes("memory"), "mb")
        f.detail = f"{f.detail} {who}".strip()
    return [f] if f else []


# ======================================================================== cpu

def evaluate_cpu(percent: float, cfg: Config) -> Finding | None:
    if percent < cfg.thresholds.cpu_warn_percent:
        return None
    return Finding(
        key="cpu", check="cpu", severity=Severity.WARNING, sustain=True,
        title=f"CPU has been near full load ({percent:.0f}%)",
        detail="The processor has stayed this busy for several checks in a row.",
        advice="If you are not running something heavy on purpose, look at the program named below. "
               "Unexpected constant load can also be a miner or other malware; a full antivirus scan is worth it.",
        data={"percent": percent})


def check_cpu(ctx: Context) -> list[Finding]:
    pct = winapi.cpu_percent(1.0)
    f = evaluate_cpu(pct, ctx.cfg)
    if f:
        who = _who(top_processes("cpu"), "cpu")
        f.detail = f"{f.detail} {who}".strip()
    return [f] if f else []


# =============================================================== frozen apps

def evaluate_hung(windows: list[dict]) -> list[Finding]:
    by_exe: dict[str, list[dict]] = {}
    for w in windows:
        by_exe.setdefault(w["exe"], []).append(w)
    out = []
    for exe, ws in by_exe.items():
        titles = "; ".join(sorted({w["title"] for w in ws if w["title"]}))[:200]
        out.append(Finding(
            key=f"hung:{exe.lower()}", check="hung", severity=Severity.WARNING, sustain=True,
            title=f"{exe} is not responding",
            detail=f"Window: {titles}" if titles else "",
            advice=f"Give it a minute. If it stays frozen, close it from Task Manager (Ctrl+Shift+Esc). "
                   f"Unsaved work in {exe} may be lost.",
            data={"exe": exe, "pids": sorted({w['pid'] for w in ws})}))
    return out


def check_hung(ctx: Context) -> list[Finding]:
    return evaluate_hung(winapi.hung_windows())


# ================================================================== antivirus

DEFENDER_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$s = Get-MpComputerStatus
$names = @{}
try { Get-MpThreat | ForEach-Object { $names[[string]$_.ThreatID] = $_.ThreatName } } catch {}
$det = @()
try {
  $det = @(Get-MpThreatDetection | ForEach-Object {
    [pscustomobject]@{
      id = [string]$_.DetectionID
      threat = $names[[string]$_.ThreatID]
      threat_id = [string]$_.ThreatID
      time = $_.InitialDetectionTime.ToUniversalTime().ToString('o')
      action_ok = [bool]$_.ActionSuccess
      resources = @($_.Resources | Select-Object -First 3)
    } })
} catch {}
[pscustomobject]@{
  service = [bool]$s.AMServiceEnabled
  antivirus = [bool]$s.AntivirusEnabled
  realtime = [bool]$s.RealTimeProtectionEnabled
  signature_age = [int]$s.AntivirusSignatureAge
  detections = $det
} | ConvertTo-Json -Depth 4 -Compress
"""

SECURITY_CENTER_SCRIPT = (
    "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | "
    "Select-Object displayName, productState | ConvertTo-Json -Compress")


def decode_product_state(state: int) -> tuple[bool, bool]:
    """Security Center's productState: middle byte says on/off, low byte says up to date."""
    enabled = bool((state >> 8) & 0x10)
    up_to_date = (state & 0xFF) == 0x00
    return enabled, up_to_date


def evaluate_security_center(products: list[dict]) -> list[Finding]:
    if not products:
        return [Finding(key="av:none", check="antivirus", severity=Severity.CRITICAL,
                        title="No antivirus is registered on this PC",
                        advice="Turn Microsoft Defender back on in Windows Security, or install an antivirus.")]
    states = [(p.get("displayName", "?"),) + decode_product_state(int(p.get("productState", 0))) for p in products]
    if not any(on for _, on, _ in states):
        names = ", ".join(n for n, _, _ in states)
        return [Finding(key="av:off", check="antivirus", severity=Severity.CRITICAL,
                        title="Antivirus protection is turned off",
                        detail=f"Registered: {names}. None of them is active.",
                        advice="Open Windows Security (or your antivirus) and turn real-time protection back on. "
                               "If you didn't turn it off, malware may have.")]
    out = []
    for name, on, fresh in states:
        if on and not fresh:
            out.append(Finding(key=f"av:stale:{name}", check="antivirus", severity=Severity.WARNING,
                               title=f"{name} definitions are out of date",
                               advice=f"Open {name} and run an update."))
    return out


def evaluate_defender(status: dict, cfg: Config, since: datetime | None) -> list[Finding]:
    out: list[Finding] = []
    if not status.get("service") or not status.get("antivirus"):
        return out  # another antivirus is in charge; Security Center covers it
    if not status.get("realtime"):
        out.append(Finding(
            key="defender:realtime", check="antivirus", severity=Severity.CRITICAL,
            title="Microsoft Defender real-time protection is OFF",
            advice="Open Windows Security > Virus & threat protection > Manage settings and turn it on. "
                   "If you didn't switch it off, treat this as suspicious."))
    age = int(status.get("signature_age") or 0)
    if age > cfg.thresholds.defender_signature_max_age_days:
        out.append(Finding(
            key="defender:signatures", check="antivirus", severity=Severity.WARNING,
            title=f"Defender virus definitions are {age} days old",
            advice="Run Windows Update, or Windows Security > Virus & threat protection > Protection updates."))
    # group repeated detections of the same threat into one finding
    groups: dict[str, list[tuple[datetime | None, dict]]] = {}
    for d in winapi.as_list(status.get("detections")):
        try:
            when = datetime.fromisoformat(d["time"].replace("Z", "+00:00"))
        except (KeyError, ValueError, AttributeError):
            when = None
        if since is not None and when is not None and when <= since:
            continue
        name = d.get("threat") or f"threat {d.get('threat_id', '?')}"
        groups.setdefault(name, []).append((when, d))
    for name, items in groups.items():
        items.sort(key=lambda x: x[0] or datetime.min.replace(tzinfo=timezone.utc))
        handled = all(bool(d.get("action_ok")) for _, d in items)
        files = sorted({r.split("_", 1)[-1] for _, d in items for r in winapi.as_list(d.get("resources"))})
        last = items[-1][0]
        count = f"{len(items)} times" if len(items) > 1 else "once"
        when_txt = f"Detected {count}, last at {last:%Y-%m-%d %H:%M} UTC. " if last else f"Detected {count}. "
        out.append(Finding(
            key=f"defender:detection:{name.lower()}", check="antivirus", kind=EVENT,
            severity=Severity.WARNING if handled else Severity.CRITICAL,
            title=f"Malware detected: {name}" + (" (removed)" if handled else " (NOT removed)"),
            detail=when_txt + (f"Files: {', '.join(files)}"[:300] if files else ""),
            advice="Defender dealt with it. If it keeps coming back, something on the PC keeps re-creating it: "
                   "check recently installed programs and run a full or offline scan." if handled else
                   "Open Windows Security > Protection history and choose an action now, then run a full scan. "
                   "Don't open the file again.",
            data={"threat": name, "handled": handled, "count": len(items)}))
    return out


DETECTION_FIRST_LOOKBACK = timedelta(days=7)


def check_antivirus(ctx: Context) -> list[Finding]:
    since = ctx.last_event_scan or (ctx.now - DETECTION_FIRST_LOOKBACK)
    try:
        status = winapi.powershell_json(DEFENDER_SCRIPT, timeout=60) or {}
    except Exception:
        status = {}
    findings = evaluate_defender(status, ctx.cfg, since) if status else []
    if not status or not status.get("antivirus"):
        try:
            products = winapi.as_list(winapi.powershell_json(SECURITY_CENTER_SCRIPT, timeout=30))
            findings += evaluate_security_center(products)
        except Exception:
            pass  # Security Center is missing on Windows Server; nothing useful to say
    return findings


# ================================================================ event logs

# (log, provider, event id) -> (severity, title, advice)
EVENT_RULES: dict[tuple[str, str, int], tuple[Severity, str, str]] = {
    ("System", "Microsoft-Windows-Kernel-Power", 41): (
        Severity.CRITICAL, "The PC restarted without shutting down properly",
        "That means a crash, a freeze that needed the power button, or a power cut. "
        "If it happens again, check temperatures, the power supply and recent driver updates."),
    ("System", "Microsoft-Windows-WER-SystemErrorReporting", 1001): (
        Severity.CRITICAL, "Windows crashed with a blue screen",
        "Note the stop code in the details. Repeated blue screens usually point to a driver, RAM or the disk."),
    ("System", "disk", 7): (
        Severity.CRITICAL, "The disk reported bad blocks",
        "Back up important files now. Bad blocks often mean the drive is starting to fail."),
    ("System", "disk", 51): (
        Severity.WARNING, "The disk had an error while paging",
        "Check the drive's health (for example with CrystalDiskInfo) and its cable."),
    ("System", "disk", 153): (
        Severity.WARNING, "The disk had to retry reads or writes",
        "One-offs are harmless; if they keep coming, the drive or its cable is getting unreliable."),
    ("System", "stornvme", 129): (
        Severity.WARNING, "The NVMe drive controller was reset",
        "Update the SSD firmware and chipset drivers if this repeats."),
    ("System", "storahci", 129): (
        Severity.WARNING, "The SATA drive controller was reset",
        "Check the SATA cable and update the chipset drivers if this repeats."),
    ("System", "Ntfs", 55): (
        Severity.CRITICAL, "File system corruption was found",
        "Run `chkdsk /scan` from an admin terminal and back up important files."),
    ("System", "Microsoft-Windows-WHEA-Logger", 18): (
        Severity.CRITICAL, "A fatal hardware error was reported",
        "This is the CPU, RAM or motherboard reporting a real fault. Undo any overclock and check temperatures."),
    ("System", "Microsoft-Windows-WHEA-Logger", 19): (
        Severity.WARNING, "A corrected hardware error was reported",
        "Windows fixed it, but if this repeats the hardware may be unstable."),
    ("System", "Microsoft-Windows-WHEA-Logger", 47): (
        Severity.WARNING, "A corrected memory error was reported",
        "Run Windows Memory Diagnostic if this keeps happening."),
    ("System", "Service Control Manager", 7031): (
        Severity.WARNING, "A Windows service crashed",
        "Windows usually restarts it. If the same service keeps crashing, reinstall or update the program it belongs to."),
    ("System", "Service Control Manager", 7034): (
        Severity.WARNING, "A Windows service crashed",
        "If the same service keeps crashing, reinstall or update the program it belongs to."),
    ("Application", "Application Hang", 1002): (
        Severity.WARNING, "An app froze and was closed",
        "If the same app keeps hanging, update it or check its add-ons."),
    ("Application", "Application Error", 1000): (
        Severity.INFO, "An app crashed",
        "One crash is normal. Several in a row means the app needs an update or a reinstall."),
}

APP_CRASH_REPEAT = 3   # this many crashes of one app in one scan -> warning

EVENTS_SCRIPT = r"""
$start = [datetime]::Parse('{start}').ToLocalTime()
$out = foreach ($log in 'System','Application') {{
  Get-WinEvent -FilterHashtable @{{LogName=$log; StartTime=$start; Level=1,2,3}} -MaxEvents 400 -ErrorAction SilentlyContinue |
    Where-Object {{ $_.Id -in {ids} }} |
    ForEach-Object {{ [pscustomobject]@{{
      log = $log; provider = $_.ProviderName; id = $_.Id; record = $_.RecordId
      time = $_.TimeCreated.ToUniversalTime().ToString('o')
      subject = [string]($_.Properties | Select-Object -First 1).Value
    }} }}
}}
@($out) | ConvertTo-Json -Compress
"""


def evaluate_events(events: list[dict]) -> list[Finding]:
    groups: dict[tuple, list[dict]] = {}
    for e in events:
        rule_key = (e.get("log"), e.get("provider"), int(e.get("id", 0)))
        if rule_key not in EVENT_RULES:
            continue
        subject = (e.get("subject") or "").strip()
        # group per app/service for crash-type events, otherwise per rule
        per_subject = rule_key[1] in ("Application Hang", "Application Error", "Service Control Manager")
        groups.setdefault(rule_key + ((subject,) if per_subject else ("",)), []).append(e)

    out = []
    for (log, provider, eid, subject), evs in groups.items():
        sev, title, advice = EVENT_RULES[(log, provider, eid)]
        if provider == "Application Error" and len(evs) >= APP_CRASH_REPEAT:
            sev, title = Severity.WARNING, "An app keeps crashing"
        if subject:
            title = f"{title}: {subject}"
        times = sorted(e["time"] for e in evs)
        count = f"{len(evs)} times" if len(evs) > 1 else "once"
        out.append(Finding(
            key=f"event:{provider}:{eid}:{subject.lower()}", check="events", kind=EVENT, severity=sev,
            title=title,
            detail=f"Logged {count}, last at {times[-1][:16].replace('T', ' ')} UTC ({log} log, {provider} {eid}).",
            advice=advice, data={"count": len(evs), "provider": provider, "id": eid}))
    return out


FIRST_SCAN_LOOKBACK = timedelta(hours=24)
MAX_LOOKBACK = timedelta(days=3)


def check_events(ctx: Context) -> list[Finding]:
    start = ctx.last_event_scan or (ctx.now - FIRST_SCAN_LOOKBACK)
    start = max(start, ctx.now - MAX_LOOKBACK)
    ids = ",".join(sorted({str(k[2]) for k in EVENT_RULES}))
    script = EVENTS_SCRIPT.format(start=start.isoformat(), ids=ids)
    events = winapi.as_list(winapi.powershell_json(script, timeout=90))
    return evaluate_events(events)


# ============================================================ reboot / uptime

REBOOT_KEYS = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
]


def reboot_pending() -> bool:
    import winreg
    for path in REBOOT_KEYS:
        try:
            winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path))
            return True
        except OSError:
            continue
    return False


def evaluate_uptime(seconds: float, pending: bool, cfg: Config) -> list[Finding]:
    days = seconds / 86400
    out = []
    if pending:
        out.append(Finding(key="reboot:pending", check="reboot", severity=Severity.INFO,
                           title="Windows is waiting for a restart to finish updates",
                           advice="Restart when convenient; some security fixes are not active until you do."))
    if days >= cfg.thresholds.uptime_warn_days:
        out.append(Finding(key="uptime", check="uptime", severity=Severity.INFO,
                           title=f"The PC hasn't restarted in {days:.0f} days",
                           advice="A restart clears leaked memory and finishes pending updates."))
    return out


def check_reboot(ctx: Context) -> list[Finding]:
    return evaluate_uptime(winapi.uptime_seconds(), reboot_pending(), ctx.cfg)


# =================================================================== registry

from . import scam  # noqa: E402  (scam.py needs nothing from this module)

# run every fast_interval_seconds; everything else every interval_seconds
FAST_CHECKS = {"scam"}

ALL_CHECKS: dict[str, Callable[[Context], list[Finding]]] = {
    "scam": scam.check,
    "disk": check_disk,
    "memory": check_memory,
    "cpu": check_cpu,
    "hung": check_hung,
    "antivirus": check_antivirus,
    "events": check_events,
    "reboot": check_reboot,
}

"""Small Windows helpers: ctypes calls and a PowerShell runner.

Everything here works as a normal user. Nothing needs admin rights.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import time
from ctypes import wintypes

IS_WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000


class PowerShellError(RuntimeError):
    pass


def powershell_json(script: str, timeout: float = 60.0):
    """Run a PowerShell snippet that ends in ConvertTo-Json and return the parsed value.

    Returns None when the script prints nothing. A single object comes back
    as a dict, several as a list (PowerShell's own behaviour).
    """
    cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
           "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script]
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout,
                          creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0)
    out = proc.stdout.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()
        raise PowerShellError(err.splitlines()[0] if err else f"exit code {proc.returncode}")
    if not out:
        return None
    return json.loads(out)


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# ---------------------------------------------------------------- memory

class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]


def memory_status() -> dict:
    st = MEMORYSTATUSEX()
    st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
        raise ctypes.WinError()
    used = st.ullTotalPhys - st.ullAvailPhys
    return {"total": st.ullTotalPhys, "available": st.ullAvailPhys,
            "percent": round(used * 100.0 / st.ullTotalPhys, 1),
            "commit_total": st.ullTotalPageFile, "commit_available": st.ullAvailPageFile}


# ---------------------------------------------------------------- cpu

def _system_times() -> tuple[int, int, int]:
    idle, kernel, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
    if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
        raise ctypes.WinError()
    f = lambda t: (t.dwHighDateTime << 32) | t.dwLowDateTime  # noqa: E731
    return f(idle), f(kernel), f(user)


def cpu_percent(sample_seconds: float = 1.0) -> float:
    i1, k1, u1 = _system_times()
    time.sleep(sample_seconds)
    i2, k2, u2 = _system_times()
    total = (k2 - k1) + (u2 - u1)   # kernel time includes idle time
    if total <= 0:
        return 0.0
    return round(100.0 * (total - (i2 - i1)) / total, 1)


# ---------------------------------------------------------------- drives

DRIVE_FIXED = 3


def fixed_drives() -> list[str]:
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    drives = []
    for n in range(26):
        if mask & (1 << n):
            root = f"{chr(65 + n)}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) == DRIVE_FIXED:
                drives.append(root)
    return drives


# ---------------------------------------------------------------- windows / processes

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


def process_path(pid: int) -> str:
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        k32.CloseHandle(h)


def hung_windows() -> list[dict]:
    """Visible top-level windows that Windows itself reports as Not Responding."""
    user32 = ctypes.windll.user32
    found: list[dict] = []
    proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def callback(hwnd, _):
        if user32.IsWindowVisible(hwnd) and user32.IsHungAppWindow(hwnd):
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            path = process_path(pid.value)
            found.append({"pid": pid.value, "title": buf.value,
                          "exe": os.path.basename(path) if path else f"pid {pid.value}"})
        return True

    user32.EnumWindows(proto(callback), 0)
    return found


def uptime_seconds() -> float:
    fn = ctypes.windll.kernel32.GetTickCount64
    fn.restype = ctypes.c_ulonglong
    return fn() / 1000.0

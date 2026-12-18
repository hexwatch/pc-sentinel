"""Remote-access scam alarm.

The most common way people lose money at a PC isn't malware. A caller
pretending to be "Microsoft", "your bank" or "the police" talks them into
installing AnyDesk, TeamViewer or Quick Assist, takes over the screen and
opens online banking or a gift card shop. Antivirus can't help, because
every program involved is legitimate.

So this check looks for the pattern instead of a program:

  remote-control tool open                         -> warning to your phone
  remote-control tool open + bank/payment page open -> critical alert to your
                                                       phone AND a full-screen
                                                       warning on the PC itself

It reads process names and window titles only. Nothing is blocked or
closed: a false alarm costs a notification, a missed one can cost savings.
"""
from __future__ import annotations

import re
import threading

from . import winapi
from .models import CONDITION, Finding, Severity

# exe name (lower case) -> product name
REMOTE_TOOLS = {
    "anydesk.exe": "AnyDesk",
    "teamviewer.exe": "TeamViewer",
    "teamviewer_desktop.exe": "TeamViewer",
    "tv_w32.exe": "TeamViewer",
    "tv_x64.exe": "TeamViewer",
    "quickassist.exe": "Quick Assist",
    "ultraviewer.exe": "UltraViewer",
    "ultraviewer_desktop.exe": "UltraViewer",
    "rustdesk.exe": "RustDesk",
    "supremo.exe": "Supremo",
    "aa_v3.exe": "Ammyy Admin",
    "ammyy_admin.exe": "Ammyy Admin",
    "aeroadmin.exe": "AeroAdmin",
    "hoptodesk.exe": "HopToDesk",
    "screenconnect.windowsclient.exe": "ScreenConnect",
    "lmi_rescue.exe": "LogMeIn Rescue",
    "logmein.exe": "LogMeIn",
    "remoting_desktop.exe": "Chrome Remote Desktop",
    "rfusclient.exe": "Remote Utilities",
    "rutserv.exe": "Remote Utilities",
    "za_connect.exe": "Zoho Assist",
    "strwinclt.exe": "Splashtop",
    "dwagent.exe": "DWService",
    "getscreen.exe": "Getscreen",
}

# These only run while someone is actually connected, so seeing the process
# is enough. The others also sit in the tray all day once installed, so for
# them we need a visible window.
SESSION_ONLY = {"quickassist.exe", "teamviewer_desktop.exe", "remoting_desktop.exe",
                "ultraviewer_desktop.exe", "screenconnect.windowsclient.exe", "aa_v3.exe",
                "ammyy_admin.exe", "lmi_rescue.exe"}

BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "opera_gx.exe",
            "vivaldi.exe", "iexplore.exe", "browser.exe", "arc.exe", "waterfox.exe", "librewolf.exe"}

# Matched against browser window titles (which carry the page title).
# Whole words, case-insensitive. Add your own bank with [scam] money_keywords.
MONEY_KEYWORDS = [
    # generic
    "bank", "banking", "online banking", "net banking", "credit union", "wire transfer",
    "money transfer", "send money", "gift card", "gift cards", "redeem", "steam wallet",
    "google play", "apple gift", "itunes", "bitcoin", "crypto", "western union", "moneygram",
    # payment services
    "paypal", "venmo", "zelle", "cash app", "revolut", "wise", "remitly", "payoneer", "skrill",
    "coinbase", "binance", "kraken", "bybit",
    # banks and services common in scam reports in the Gulf and elsewhere
    "al rajhi", "alrajhi", "alinma", "riyad bank", "snb", "alahli", "stc pay", "emirates nbd",
    "adcb", "fab", "mashreq", "qnb", "kfh", "absher",
    "chase", "wells fargo", "bank of america", "citibank", "hsbc", "barclays", "lloyds",
    "natwest", "santander", "ing", "commerzbank", "sparkasse",
    # Arabic
    "بنك", "مصرف", "الراجحي", "الإنماء", "الأهلي", "تحويل", "حوالة", "بطاقة هدايا",
]


def _keyword_regex(words: list[str]) -> re.Pattern:
    """Latin keywords match as whole words ("ing" must not hit "banking").
    Arabic keywords match anywhere, because Arabic glues prefixes such as
    "al-" (ال) or "bi-" (ب) onto the word: البنك contains بنك."""
    words = {w.strip().lower() for w in words if w.strip()}
    latin = sorted((re.escape(w) for w in words if w.isascii()), key=len, reverse=True)
    other = sorted((re.escape(w) for w in words if not w.isascii()), key=len, reverse=True)
    parts = []
    if latin:
        parts.append(r"(?<![\w])(?:" + "|".join(latin) + r")(?![\w])")
    if other:
        parts.append("(?:" + "|".join(other) + ")")
    return re.compile("|".join(parts) or r"(?!x)x", re.IGNORECASE)


def remote_tools_open(processes: list[dict], windows: list[dict], session: int,
                      trusted: set[str]) -> dict[str, str]:
    """{product: exe} for remote-control tools that look in use right now."""
    found: dict[str, str] = {}
    for w in windows:
        exe = w["exe"].lower()
        if exe in REMOTE_TOOLS and w.get("title", "").strip():
            found.setdefault(REMOTE_TOOLS[exe], exe)
    for p in processes:
        exe = p["exe"].lower()
        if exe in SESSION_ONLY and p.get("session", 1) == session:
            found.setdefault(REMOTE_TOOLS[exe], exe)
    return {name: exe for name, exe in found.items()
            if name.lower() not in trusted and exe not in trusted}


def money_pages(windows: list[dict], pattern: re.Pattern) -> list[str]:
    titles = []
    for w in windows:
        if w["exe"].lower() in BROWSERS and pattern.search(w.get("title", "")):
            titles.append(w["title"])
    return titles


TEXT = {
    "en": {
        "remote_title": "{tool} is open: someone may be controlling this PC",
        "remote_detail": "Remote-control software is running with a window open.",
        "remote_advice": "If you're using it yourself, ignore this (or add it to trusted_tools). If a stranger "
                         "or a caller asked to install it, close it and hang up.",
        "scam_title": "Possible scam in progress: {tool} is controlling the PC while a money page is open",
        "scam_detail": "Open at the same time: {pages}",
        "scam_advice": "Call the person who uses this PC now. Tell them to hang up, unplug the internet and "
                       "not type any code or password. Banks, Microsoft and the police never ask for remote access.",
        "popup_title": "STOP - possible scam",
        "popup": "Someone is controlling this computer remotely ({tool}), and a bank or payment page is open.\n\n"
                 "Banks, Microsoft and the police NEVER ask you to install remote-control software.\n\n"
                 "Hang up the phone. Unplug the internet. Don't type any code or password.\n"
                 "If you already sent money, call your bank now.",
    },
    "ar": {
        "remote_title": "برنامج التحكم عن بعد {tool} مفتوح: قد يكون شخص ما يتحكم بهذا الجهاز",
        "remote_detail": "يوجد برنامج تحكم عن بعد يعمل ونافذته مفتوحة.",
        "remote_advice": "إذا كنت أنت من يستخدمه فتجاهل هذا التنبيه. وإذا طلب منك شخص غريب أو متصل تثبيته، "
                         "فأغلقه وأنهِ المكالمة.",
        "scam_title": "احتمال احتيال الآن: {tool} يتحكم بالجهاز وصفحة بنك أو دفع مفتوحة",
        "scam_detail": "المفتوح الآن: {pages}",
        "scam_advice": "اتصل الآن بمن يستخدم هذا الجهاز، واطلب منه إنهاء المكالمة وفصل الإنترنت وعدم إدخال أي رمز "
                       "أو كلمة مرور. البنوك ومايكروسوفت والشرطة لا تطلب أبداً التحكم بجهازك عن بعد.",
        "popup_title": "توقف - احتمال احتيال",
        "popup": "يوجد شخص يتحكم بهذا الكمبيوتر عن بعد ({tool})، وصفحة بنك أو دفع مفتوحة الآن.\n\n"
                 "البنوك ومايكروسوفت والشرطة لا تطلب منك أبداً تثبيت برنامج تحكم عن بعد.\n\n"
                 "أنهِ المكالمة. افصل الإنترنت. لا تدخل أي رمز أو كلمة مرور.\n"
                 "إذا كنت قد حوّلت أموالاً، اتصل ببنكك فوراً.",
    },
}


def _t(lang: str, key: str, **kw) -> str:
    langs = ["en", "ar"] if lang == "both" else [lang if lang in TEXT else "en"]
    return "\n".join(TEXT[l][key].format(**kw) for l in langs)


def evaluate(processes: list[dict], windows: list[dict], session: int, *, trusted: list[str],
             extra_keywords: list[str], language: str = "en") -> list[Finding]:
    trusted_set = {t.strip().lower() for t in trusted}
    tools = remote_tools_open(processes, windows, session, trusted_set)
    if not tools:
        return []
    tool_names = ", ".join(sorted(tools))
    pages = money_pages(windows, _keyword_regex(MONEY_KEYWORDS + list(extra_keywords)))
    if pages:
        shown = "; ".join(p[:80] for p in pages[:3])
        return [Finding(
            key="scam:remote+money", check="scam", severity=Severity.CRITICAL, kind=CONDITION,
            title=_t(language, "scam_title", tool=tool_names),
            detail=_t(language, "scam_detail", pages=shown),
            advice=_t(language, "scam_advice"),
            data={"tools": sorted(tools), "pages": pages[:3], "popup": True})]
    return [Finding(
        key=f"scam:remote:{name.lower()}", check="scam", severity=Severity.WARNING, kind=CONDITION,
        title=_t(language, "remote_title", tool=name),
        detail=_t(language, "remote_detail"),
        advice=_t(language, "remote_advice"),
        data={"tools": [name]}) for name in sorted(tools)]


def check(ctx) -> list[Finding]:
    s = ctx.cfg.scam
    if not s.enabled:
        return []
    return evaluate(winapi.running_processes(), winapi.visible_windows(), winapi.current_session(),
                    trusted=s.trusted_tools, extra_keywords=s.money_keywords, language=s.language)


def popup_text(finding: Finding, language: str) -> tuple[str, str]:
    tool = ", ".join(finding.data.get("tools", [])) or "remote control"
    langs = ["en", "ar"] if language == "both" else [language if language in TEXT else "en"]
    title = " / ".join(TEXT[l]["popup_title"] for l in langs)
    body = "\n\n----------\n\n".join(TEXT[l]["popup"].format(tool=tool) for l in langs)
    return title, body


def show_popup(finding: Finding, language: str, box=None) -> threading.Thread:
    """Full-screen-priority warning on the PC, in a thread so monitoring continues."""
    title, body = popup_text(finding, language)
    t = threading.Thread(target=box or winapi.warning_box, args=(title, body), daemon=True)
    t.start()
    return t

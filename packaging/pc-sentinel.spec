# PyInstaller spec: one folder with two programs that share one runtime.
#   pc-sentinel.exe             console: init, check, test-notify, install ...
#   pc-sentinel-background.exe  no window: what `install` starts at sign-in
# Build:  pyinstaller packaging/pc-sentinel.spec   (from the repo root)

import os

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
ICON = os.path.join(ROOT, "assets", "icon.ico")

a = Analysis(
    [os.path.join(SPECPATH, "entry.py")],
    pathex=[os.path.join(ROOT, "src")],
    excludes=["tkinter", "unittest", "pydoc", "test", "lib2to3"],
)
pyz = PYZ(a.pure)

common = dict(exclude_binaries=True, icon=ICON, upx=False, version=None)
console = EXE(pyz, a.scripts, [], name="pc-sentinel", console=True, **common)
background = EXE(pyz, a.scripts, [], name="pc-sentinel-background", console=False, **common)

COLLECT(console, background, a.binaries, a.datas, name="PC-Sentinel", upx=False)

# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置：目录模式（onedir），关闭 UPX。

目录模式 + 不加壳 + 不压缩，是减少静态误报的基本要求（见项目方案第 9 节）。
构建：python tools/build_exe.py
"""

a = Analysis(
    ["tools/pyinjector_main.py"],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=["tkinter", "tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox"],
    hookspath=[],
    runtime_hooks=[],
    excludes=["numpy", "pandas", "matplotlib", "PIL", "pytest", "setuptools"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="pyinjector",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon="b.ico",
    version="tools/version_info.txt",
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="pyinjector",
)

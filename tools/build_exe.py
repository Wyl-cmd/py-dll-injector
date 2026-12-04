"""打包入口：``python tools/build_exe.py``。

产物在 ``dist/pyinjector/``（目录模式，可直接整个目录拷走）。
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    if sys.platform != "win32":
        raise SystemExit("打包只能在 Windows 上进行")
    spec = os.path.join(ROOT, "pyinjector.spec")
    if not os.path.isfile(spec):
        raise SystemExit(f"找不到 {spec}")
    print("== 运行 PyInstaller（目录模式，关闭 UPX）==")
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", spec], check=True)
    output = os.path.join(ROOT, "dist", "pyinjector")
    executable = os.path.join(output, "pyinjector.exe")
    if not os.path.isfile(executable):
        raise SystemExit(f"打包没有产出 {executable}")
    print(f"== 完成：{output} ==")
    print(f"   可执行文件：{executable}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

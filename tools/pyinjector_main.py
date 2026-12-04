"""打包后的程序入口（PyInstaller 从脚本启动，不能用包内的相对导入）。"""

from __future__ import annotations

import sys

from py_dll_injector.cli import main

if __name__ == "__main__":
    sys.exit(main())

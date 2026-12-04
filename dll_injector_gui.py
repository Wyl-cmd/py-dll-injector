"""旧版图形界面的兼容入口：等价于 ``pyinjector gui``。

真正的界面在 ``py_dll_injector/gui.py``。保留这个文件名是为了让原来的
``python dll_injector_gui.py`` 用法继续可用。
"""

from __future__ import annotations

import sys

from py_dll_injector.gui import main

if __name__ == "__main__":
    pid = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
    sys.exit(main(pid))

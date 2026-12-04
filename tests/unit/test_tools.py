"""仓库内辅助脚本的单元测试（不调用真实的编译工具链）。"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
BUILD_SAMPLES = ROOT / "tools" / "build_samples.py"


def load_build_samples() -> object:
    spec = importlib.util.spec_from_file_location("build_samples", BUILD_SAMPLES)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BuildSamplesTest(unittest.TestCase):
    def test_messages_survive_narrow_stream_encoding(self) -> None:
        """回归：脚本会打印中文，而输出重定向到管道时 Python 按系统代码页编码。

        CI 的 Windows 机器是英文系统（cp1252），中文全部编不了，脚本在第一行
        「== 配置 …」提示处就抛 UnicodeEncodeError，连 CMake 都还没开始配置。
        """
        module = load_build_samples()
        raw = io.BytesIO()
        narrow = io.TextIOWrapper(raw, encoding="cp1252")
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(module, "find_cmake", return_value="cmake"))
            stack.enter_context(mock.patch.object(module, "choose_generator", return_value="Visual Studio Fake"))
            stack.enter_context(mock.patch.object(module.subprocess, "run"))
            stack.enter_context(redirect_stdout(narrow))
            stack.enter_context(redirect_stderr(narrow))
            code = module.main(["--arch", "x64"])
        narrow.flush()
        self.assertEqual(code, 0)
        self.assertIn(b"x64", raw.getvalue())


if __name__ == "__main__":
    unittest.main()

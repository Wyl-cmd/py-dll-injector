"""命令行骨架的测试：只验证契约，不触发注入。"""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from py_dll_injector.cli import EXIT_FAIL, EXIT_NOT_IMPLEMENTED, EXIT_OK, IMPLEMENTED, STAGE_OF, main


def run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class HelpTest(unittest.TestCase):
    def test_no_args_prints_help(self) -> None:
        code, out, _ = run([])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("pyinjector", out)
        self.assertIn("doctor", out)

    def test_version(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(io.StringIO()):
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_missing_required_argument_exits(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stderr(io.StringIO()):
                main(["inject", "1234"])
        self.assertEqual(ctx.exception.code, 2)

    def test_help_survives_narrow_stream_encoding(self) -> None:
        """回归：输出重定向到管道时 Python 按系统代码页编码，英文系统上是 cp1252。

        中文帮助在 cp1252 下全部编不了，--help 会直接抛 UnicodeEncodeError。
        CI 的 Windows 机器正是英文系统；单元测试默认用 StringIO，测不出这个问题。
        """
        raw = io.BytesIO()
        narrow = io.TextIOWrapper(raw, encoding="cp1252")
        with redirect_stdout(narrow), redirect_stderr(narrow):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        narrow.flush()
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(b"pyinjector", raw.getvalue())


class DoctorTest(unittest.TestCase):
    def test_doctor_runs(self) -> None:
        code, out, _ = run(["doctor"])
        self.assertIn(code, (EXIT_OK, 1))
        self.assertIn("环境自检", out)
        self.assertIn("工具", out)

    def test_doctor_json(self) -> None:
        code, out, _ = run(["doctor", "--json"])
        self.assertIn(code, (EXIT_OK, 1))
        data = json.loads(out)
        self.assertIn(data["tool_bits"], (32, 64))
        self.assertIsInstance(data["resolved"], dict)
        self.assertIn("OpenProcess", data["resolved"])


class SkeletonTest(unittest.TestCase):
    def test_unimplemented_commands_report_their_stage(self) -> None:
        cases = [
            (["call", "1234", "--dll", "a.dll", "--export", "f"], "call"),
            (["log", "1234"], "log"),
            (["watch", "--name", "a.exe", "--dll", "b.dll"], "watch"),
            (["gui"], "gui"),
        ]
        for argv, command in cases:
            code, _, err = run(argv)
            self.assertEqual(code, EXIT_NOT_IMPLEMENTED, msg=command)
            self.assertIn(f"阶段 {STAGE_OF[command]}", err, msg=command)

    def test_every_command_is_either_implemented_or_staged(self) -> None:
        commands = {"doctor", "list", "inspect", "check", "inject", "eject", "launch", "call", "log", "watch",
                    "history", "gui"}
        self.assertEqual(IMPLEMENTED | set(STAGE_OF), commands)
        self.assertFalse(IMPLEMENTED & set(STAGE_OF), "同一个命令不能既实现又标为待实现")

    def test_list_runs(self) -> None:
        code, out, _ = run(["list", "--limit", "3"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("PID", out)

    def test_list_json(self) -> None:
        code, out, _ = run(["list", "--limit", "2", "--json"])
        self.assertEqual(code, EXIT_OK)
        rows = json.loads(out)
        self.assertLessEqual(len(rows), 2)

    def test_usage_error_for_missing_target(self) -> None:
        code, _, err = run(["inspect"])
        self.assertEqual(code, 2)
        self.assertIn("用法错误", err)

    def test_usage_error_for_unknown_name(self) -> None:
        code, _, err = run(["inspect", "--name", "绝对不存在的进程名.exe"])
        self.assertEqual(code, 2)
        self.assertIn("没有找到进程", err)

    def test_check_blocks_missing_target_process(self) -> None:
        code, out, _ = run(["check", "999999", "--dll", "x.dll"])
        self.assertEqual(code, EXIT_FAIL)
        self.assertIn("预检结果", out)

    def test_history_runs(self) -> None:
        code, out, _ = run(["history", "--limit", "3"])
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(out.strip())


if __name__ == "__main__":
    unittest.main()

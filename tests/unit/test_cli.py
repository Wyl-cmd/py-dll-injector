"""命令行骨架的测试：只验证契约，不触发注入。"""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from py_dll_injector.cli import EXIT_NOT_IMPLEMENTED, EXIT_OK, STAGE_OF, main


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
            (["list"], "list"),
            (["inject", "1234", "--dll", "a.dll"], "inject"),
            (["check", "1234", "--dll", "a.dll"], "check"),
            (["launch", "a.exe"], "launch"),
        ]
        for argv, command in cases:
            code, _, err = run(argv)
            self.assertEqual(code, EXIT_NOT_IMPLEMENTED, msg=command)
            self.assertIn(f"阶段 {STAGE_OF[command]}", err, msg=command)

    def test_every_command_has_a_stage(self) -> None:
        parser_commands = {"doctor", "list", "inspect", "check", "inject", "eject", "launch", "call", "log", "watch",
                           "history", "gui"}
        self.assertEqual(set(STAGE_OF) | {"doctor"}, parser_commands)


if __name__ == "__main__":
    unittest.main()

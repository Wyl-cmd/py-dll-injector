"""端到端：阶段 4 的远程调用、日志通道、watch 与历史重放。"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest

from py_dll_injector import launcher, pipe, pipeline, remote
from py_dll_injector.pipeline import InjectionRequest

from .test_inject_roundtrip import REASON

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def sample(arch: str, name: str) -> str:
    return os.path.join(ROOT, "samples", "build", arch, "Release", name)


def require(path: str) -> str:
    if not os.path.isfile(path):
        raise unittest.SkipTest(f"样例未构建：{path}")
    return path


def cli(*args: str, timeout: float = 30.0, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "py_dll_injector", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=ROOT,
        # 子进程的输出编码固定为 UTF-8，测试才知道用什么解码（程序本身对 cp1252 有回归测试）
        env={**os.environ, "PYTHONIOENCODING": "utf-8", **(env or {})},
    )


@unittest.skipIf(REASON is not None, REASON or "")
class RemoteCallTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dll = require(sample("x64", "probe.dll"))
        self.launched = launcher.launch(require(sample("x64", "target.exe")), "--alertable")
        time.sleep(0.4)
        report = pipeline.inject(InjectionRequest(pid=self.launched.pid, dll_path=self.dll, settle=0.2))
        self.assertTrue(report.ok, msg=report.render())

    def tearDown(self) -> None:
        self.launched.terminate()
        self.launched.close()

    def test_add(self) -> None:
        result = remote.call_export(self.launched.pid, self.dll, "PyInjector_Add", [2, 40], timeout=3.0)
        self.assertEqual(result.value, 42)
        self.assertGreater(result.value, 0)
        self.assertEqual(len(result.raw), 8)

    def test_log_roundtrip(self) -> None:
        lines: list[str] = []
        server = pipe.LogServer(self.launched.pid, lines.append).start()
        try:
            time.sleep(0.2)
            result = remote.call_export(
                self.launched.pid, self.dll, "PyInjector_Log", ["a:hello-from-test"], timeout=3.0
            )
            self.assertEqual(result.value, 1)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not lines:
                time.sleep(0.05)
            self.assertIn("hello-from-test", "".join(lines), msg=str(lines))
        finally:
            server.stop()

    def test_cli_call(self) -> None:
        result = cli(
            "call", str(self.launched.pid), "--dll", self.dll, "--export", "PyInjector_Add", "--args", "2,40"
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("42", result.stdout)

    def test_cli_log(self) -> None:
        log = subprocess.Popen(
            [sys.executable, "-m", "py_dll_injector", "log", str(self.launched.pid), "--timeout", "6"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", cwd=ROOT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        try:
            time.sleep(1.0)
            remote.call_export(
                self.launched.pid, self.dll, "PyInjector_Log", ["a:hello-from-cli-log"], timeout=3.0
            )
            output, error = log.communicate(timeout=12)
        finally:
            if log.poll() is None:
                log.kill()
        self.assertEqual(log.returncode, 0, msg=error)
        self.assertIn("hello-from-cli-log", output)

    def test_cli_call_json(self) -> None:
        result = cli(
            "call", str(self.launched.pid), "--dll", self.dll, "--export", "PyInjector_Add",
            "--args", "2,40", "--json",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn('"value": 42', result.stdout)


@unittest.skipIf(REASON is not None, REASON or "")
class WatchAndHistoryTest(unittest.TestCase):
    def test_watch_waits_for_process(self) -> None:
        dll = require(sample("x64", "probe.dll"))
        exe = require(sample("x64", "target.exe"))
        watch = subprocess.Popen(
            [sys.executable, "-m", "py_dll_injector", "watch", "--name", "target.exe",
             "--dll", dll, "--timeout", "20"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", cwd=ROOT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        launched = None
        try:
            time.sleep(1.0)
            launched = launcher.launch(exe)
            output, error = watch.communicate(timeout=25)
        finally:
            if watch.poll() is None:
                watch.kill()
            if launched is not None:
                launched.terminate()
                launched.close()
        self.assertEqual(watch.returncode, 0, msg=error)
        self.assertIn("注入结果：成功", output)

    def test_history_replay_reruns(self) -> None:
        dll = require(sample("x64", "probe.dll"))
        launched = launcher.launch(require(sample("x64", "target.exe")))
        try:
            time.sleep(0.4)
            report = pipeline.inject(InjectionRequest(pid=launched.pid, dll_path=dll, settle=0.2))
            self.assertTrue(report.ok, msg=report.render())
            from py_dll_injector import history

            history.record(report)
            result = cli("history", "--replay", "probe.dll")
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertIn("注入结果：成功", result.stdout)
        finally:
            launched.terminate()
            launched.close()


if __name__ == "__main__":
    unittest.main()

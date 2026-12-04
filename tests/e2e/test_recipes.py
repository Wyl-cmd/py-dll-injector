"""端到端：阶段 3 的各个配方（真实注入 samples 里的靶子）。

需要先构建样例，并设置 PYINJECTOR_E2E=1。
"""

from __future__ import annotations

import os
import time
import unittest

from py_dll_injector import launcher, pipeline, target
from py_dll_injector.pipeline import InjectionRequest

from .test_inject_roundtrip import REASON

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUNNING_64 = ("R1", "R2", "R3", "R4", "R5", "R8", "R9")


def sample(arch: str, name: str) -> str:
    return os.path.join(ROOT, "samples", "build", arch, "Release", name)


def require(path: str) -> str:
    if not os.path.isfile(path):
        raise unittest.SkipTest(f"样例未构建：{path}")
    return path


def eject_fully(pid: int, dll: str) -> None:
    for _ in range(3):
        report = pipeline.eject(pid, dll, timeout=3.0)
        if report.ok:
            return
        if report.failure and "没有加载" in report.failure.detail:
            return


@unittest.skipIf(REASON is not None, REASON or "")
class RunningRecipes64Test(unittest.TestCase):
    """64 位目标上逐个跑运行中的配方，每次之后卸载复位。"""

    def test_all_recipes(self) -> None:
        dll = require(sample("x64", "probe.dll"))
        exe = require(sample("x64", "target.exe"))
        launched = launcher.launch(exe, "--alertable --window")
        try:
            time.sleep(0.4)
            for method in RUNNING_64:
                with self.subTest(method=method):
                    report = pipeline.inject(
                        InjectionRequest(pid=launched.pid, dll_path=dll, method=method, settle=0.2)
                    )
                    self.assertTrue(report.ok, msg=f"{method}\n{report.render()}")
                    self.assertGreaterEqual(report.level, pipeline.Level.L1)
                    self.assertIsNotNone(target.profile(launched.pid).module_named("probe.dll"))
                    eject_fully(launched.pid, dll)
                    self.assertIsNone(target.profile(launched.pid).module_named("probe.dll"), msg=method)
        finally:
            launched.terminate()
            launched.close()


@unittest.skipIf(REASON is not None, REASON or "")
class CrossBitnessRecipesTest(unittest.TestCase):
    """64 位工具注入 32 位目标：支持 R1–R4、R9；R5 / R8 必须明确拒绝。"""

    def setUp(self) -> None:
        if target.host_bits() != 64:
            self.skipTest("需要 64 位宿主才能跑 WOW64 目标")
        self.dll = require(sample("x86", "probe.dll"))
        self.launched = launcher.launch(require(sample("x86", "target.exe")), "--alertable --window")
        time.sleep(0.4)

    def tearDown(self) -> None:
        self.launched.terminate()
        self.launched.close()

    def test_supported_methods(self) -> None:
        for method in ("R1", "R2", "R3", "R4", "R9"):
            with self.subTest(method=method):
                report = pipeline.inject(
                    InjectionRequest(pid=self.launched.pid, dll_path=self.dll, method=method, settle=0.2)
                )
                self.assertTrue(report.ok, msg=f"{method}\n{report.render()}")
                eject_fully(self.launched.pid, self.dll)

    def test_unsupported_methods_are_blocked(self) -> None:
        for method, keyword in (("R5", "跨位数"), ("R8", "同位数")):
            with self.subTest(method=method):
                report = pipeline.inject(
                    InjectionRequest(pid=self.launched.pid, dll_path=self.dll, method=method, settle=0.1)
                )
                self.assertFalse(report.ok, msg=f"{method} 不应执行：\n{report.render()}")
                self.assertIsNotNone(report.failure)
                self.assertIn(keyword, report.failure.detail, msg=report.render())


@unittest.skipIf(REASON is not None, REASON or "")
class LaunchRecipesTest(unittest.TestCase):
    """启动时注入：R6 只支持同位数，R7 跨位数也支持。"""

    def _run(self, arch: str, method: str) -> pipeline.InjectionReport:
        dll = require(sample(arch, "probe.dll"))
        exe = require(sample(arch, "target.exe"))
        report, launched = pipeline.launch_and_inject(exe, "--alertable", dll, method=method, settle=0.2)
        launched.terminate()
        launched.close()
        return report

    def test_r6_x64(self) -> None:
        report = self._run("x64", "R6")
        self.assertTrue(report.ok, msg=report.render())
        self.assertEqual(report.validation.get("L1"), pipeline.PASSED)
        self.assertEqual(report.validation.get("L2"), pipeline.PASSED)

    def test_r7_x64(self) -> None:
        report = self._run("x64", "R7")
        self.assertTrue(report.ok, msg=report.render())
        self.assertEqual(report.validation.get("L2"), pipeline.PASSED)

    def test_r7_x86(self) -> None:
        if target.host_bits() != 64:
            self.skipTest("需要 64 位宿主才能跑 WOW64 目标")
        report = self._run("x86", "R7")
        self.assertTrue(report.ok, msg=report.render())

    def test_r6_x86_is_refused(self) -> None:
        if target.host_bits() != 64:
            self.skipTest("需要 64 位宿主才能跑 WOW64 目标")
        report = self._run("x86", "R6")
        self.assertFalse(report.ok, msg=report.render())
        self.assertIn("没有验证", report.failure.detail if report.failure else "")


if __name__ == "__main__":
    unittest.main()

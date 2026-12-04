"""靶场端到端测试：用 samples/ 里的探针 DLL 与靶子进程验证 L2 握手与策略行为。

需要先构建样例（见 samples/CMakeLists.txt），并设置 PYINJECTOR_E2E=1。
"""

from __future__ import annotations

import os
import time
import unittest

from py_dll_injector import launcher, target
from tests.e2e.test_inject_roundtrip import REASON

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def sample(arch: str, name: str) -> str:
    return os.path.join(ROOT, "samples", "build", arch, "Release", name)


def require(path: str) -> str:
    if not os.path.isfile(path):
        raise unittest.SkipTest(f"样例未构建：{path}（见 samples/CMakeLists.txt）")
    return path


@unittest.skipIf(REASON is not None, REASON or "")
class SampleHandshakeTest(unittest.TestCase):
    """probe.dll 带 SDK 导出，注入后应该达到 L2（入口点执行完、导出可调用）。"""

    def _roundtrip(self, arch: str) -> None:
        dll = require(sample(arch, "probe.dll"))
        exe = require(sample(arch, "target.exe"))
        launched = launcher.launch(exe, "--alertable")
        from py_dll_injector import pipeline
        from py_dll_injector.pipeline import InjectionRequest

        try:
            time.sleep(1.0)
            report = pipeline.inject(InjectionRequest(pid=launched.pid, dll_path=dll, settle=0.5))
            self.assertEqual(report.min_success_level, pipeline.Level.L2)
            self.assertTrue(report.ok, msg=report.render())
            self.assertEqual(report.validation.get("L2"), pipeline.PASSED, msg=report.render())
            profile = target.profile(launched.pid)
            self.assertIsNotNone(profile.module_named("probe.dll"))
        finally:
            launched.terminate()
            launched.close()

    def test_x64_handshake(self) -> None:
        self._roundtrip("x64")

    def test_x86_handshake(self) -> None:
        if target.host_bits() != 64:
            self.skipTest("需要 64 位宿主才能跑 WOW64 目标")
        self._roundtrip("x86")


@unittest.skipIf(REASON is not None, REASON or "")
class LaunchMitigationTest(unittest.TestCase):
    """启动器造出的策略目标，才是真实的反注入场景。"""

    def test_signature_policy_blocks_unsigned_dll(self) -> None:
        from py_dll_injector import pipeline

        dll = require(sample("x64", "probe.dll"))
        launched = launcher.launch(
            os.path.join(SYSTEM32, "timeout.exe"), "/t 300 /nobreak", mitigations=["signature"]
        )
        try:
            time.sleep(1.0)
            profile = target.profile(launched.pid)
            self.assertTrue(profile.policies.get("signature"), msg=profile.policy_text())
            pre = pipeline.precheck(launched.pid, dll)
            self.assertFalse(pre.can_proceed, msg=pre.render())
            self.assertTrue(any("不规避" in blocker for blocker in pre.blockers), msg=pre.blockers)
        finally:
            launched.terminate()
            launched.close()

    def test_acg_target_still_accepts_loader_recipe(self) -> None:
        """ACG 只禁止目标自己生成可执行内存；外部进程用加载器类手法仍可用（实测结论）。"""
        from py_dll_injector import pipeline
        from py_dll_injector.pipeline import InjectionRequest

        dll = require(sample("x64", "probe.dll"))
        launched = launcher.launch(
            os.path.join(SYSTEM32, "timeout.exe"), "/t 300 /nobreak", mitigations=["acg"]
        )
        try:
            time.sleep(1.0)
            self.assertTrue(target.profile(launched.pid).policies.get("dynamic_code"))
            report = pipeline.inject(InjectionRequest(pid=launched.pid, dll_path=dll, settle=0.3))
            self.assertTrue(report.ok, msg=report.render())
        finally:
            launched.terminate()
            launched.close()

    def test_suspended_target_reports_loader_not_ready(self) -> None:
        """挂起创建的进程枚举不到模块（加载器还没建立模块链）。

        这是当前已知限制：R7「启动并注入」需要 PEB 级枚举，属于阶段 3。
        所以这里的期望是「失败 + 明确指出原因」，而不是含糊的失败或假成功。
        """
        from py_dll_injector import pipeline
        from py_dll_injector.pipeline import InjectionRequest

        dll = require(sample("x64", "probe.dll"))
        exe = require(sample("x64", "target.exe"))
        launched = launcher.launch(exe, "--beats 0", suspended=True)
        try:
            self.assertTrue(launched.suspended)
            pre = pipeline.precheck(launched.pid, dll)
            self.assertTrue(any("模块列表暂时不可用" in warning for warning in pre.warnings), msg=pre.warnings)
            report = pipeline.inject(
                InjectionRequest(pid=launched.pid, dll_path=dll, settle=0.0, resume=launched.resume)
            )
            self.assertFalse(report.ok)
            detail = report.failure.detail if report.failure else ""
            self.assertIn("阶段 3", detail, msg=report.render())
        finally:
            launched.terminate()
            launched.close()


if __name__ == "__main__":
    unittest.main()

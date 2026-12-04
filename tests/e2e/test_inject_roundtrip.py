"""端到端测试：真实注入。

默认跳过，需要 ``PYINJECTOR_E2E=1`` 才运行。测试只对自己启动的子进程操作，
结束时全部清理，不碰任何已有进程。
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from ctypes import wintypes
from unittest import mock

import psutil

from py_dll_injector import pipeline, target
from py_dll_injector.pipeline import InjectionRequest

ENABLED = os.environ.get("PYINJECTOR_E2E") == "1"
SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
SYSWOW64 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64")
NO_WINDOW = 0x08000000


def _skip_reason() -> str | None:
    if not ENABLED:
        return "设置 PYINJECTOR_E2E=1 才运行端到端测试"
    if os.name != "nt":
        return "只在 Windows 上运行"
    return None


REASON = _skip_reason()


def _short_path(path: str) -> str:
    """8.3 短路径名；本机这个卷不生成短名时返回原路径。"""
    buffer = ctypes.create_unicode_buffer(1024)
    get_short = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
    get_short.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    get_short.restype = wintypes.DWORD
    return buffer.value if get_short(path, buffer, len(buffer)) else path


class Child:
    """一个自己启动的靶子进程。"""

    def __init__(self, command: list[str] | None = None, env: dict | None = None) -> None:
        if command is None:
            code = "import time\nwhile True: time.sleep(1)\n"
            command = [sys._base_executable, "-I", "-c", code]
        self.process = subprocess.Popen(
            command, creationflags=NO_WINDOW, close_fds=True, env=env if env is not None else None
        )
        self.pid = self.process.pid
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"子进程提前退出：{command[0]}")
            try:
                profile = target.profile(self.pid)
                # 以 kernel32 已在模块链上为准；只看「列表非空」会撞上加载器还没建完的窗口
                if profile.modules_ok and target.loader_ready(profile.modules):
                    return
            except target.TargetError:
                pass
            time.sleep(0.1)
        raise RuntimeError("子进程没有就绪")

    def close(self) -> None:
        try:
            self.process.kill()
            self.process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def alive(self) -> bool:
        return self.process.poll() is None


@unittest.skipIf(REASON is not None, REASON or "")
class InjectRoundTripTest(unittest.TestCase):
    """注入 -> 落位 -> 重复注入 -> 卸载。"""

    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="pyinj-")
        # 用含中文的路径验证必须是 UTF-16 + W 版本接口
        self.dll = os.path.join(self.dir, "注入测试.dll")
        shutil.copy2(os.path.join(SYSTEM32, "winmm.dll"), self.dll)
        self.child = Child()

    def tearDown(self) -> None:
        self.child.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def evidence(self) -> str:
        """断言失败时附上目标的完整模块列表。

        有些问题只在 CI 机器上出现、开发机上复现不了；失败信息里没有模块列表就没法定位。
        """
        try:
            modules = target.modules_of(self.child.pid)
        except target.TargetError as exc:
            return f"\n目标模块列表读不出来：{exc}"
        lines = [f"  0x{module.base:X}  {module.name}  {module.path}" for module in modules]
        return "\n目标模块列表：\n" + "\n".join(lines)

    def test_inject_reaches_l1_with_matching_base(self) -> None:
        report = pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.5))
        self.assertTrue(report.ok, msg=report.render() + self.evidence())
        self.assertGreaterEqual(report.level, pipeline.Level.L1)
        self.assertIsNotNone(report.module_base)
        module = target.profile(self.child.pid).module_named(os.path.basename(self.dll))
        self.assertIsNotNone(module, msg=self.evidence())
        self.assertEqual(report.module_base, module.base)
        self.assertTrue(self.child.alive())

    def test_chinese_path_loads(self) -> None:
        self.assertIn("注入测试", self.dll)
        report = pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.2))
        self.assertTrue(report.ok, msg=report.render() + self.evidence())

    def test_name_outside_system_code_page_loads(self) -> None:
        """回归（CI 上 4 个用例失败的原因）：文件名里有系统代码页表示不了的字符。

        Toolhelp32 把这类字符报成问号（英文系统上的汉字、中文系统上的 emoji），落位核对
        曾因此把加载成功判成失败。本机用 emoji 复现同样的机制；系统代码页能表示它时跳过。
        """
        name = f"测试{chr(0x1F600)}.dll"
        if target.lossy_form(name) == name:
            self.skipTest("本机的系统代码页能表示这个文件名，复现不了")
        dll = os.path.join(self.dir, name)
        shutil.copy2(os.path.join(SYSTEM32, "winmm.dll"), dll)
        report = pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=dll, settle=0.2))
        self.assertTrue(report.ok, msg=report.render() + self.evidence())
        self.assertEqual(report.validation.get("L1"), pipeline.PASSED, msg=report.render())
        self.assertIsNotNone(target.profile(self.child.pid).module_named(name), msg=self.evidence())

    def test_short_path_form_finds_module(self) -> None:
        """同一个文件用 8.3 短路径名指定时，落位核对也必须对得上。

        CI 的临时目录本身就是短名写法（``C:\\Users\\RUNNER~1\\...``）。本机不生成短名时跳过。
        """
        short = _short_path(self.dll)
        if os.path.normcase(short) == os.path.normcase(self.dll):
            self.skipTest("本机不生成 8.3 短路径名")
        report = pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=short, settle=0.2))
        self.assertTrue(report.ok, msg=report.render() + self.evidence())

    def test_l1_falls_back_to_returned_handle_when_path_differs(self) -> None:
        """目标登记的路径与传入写法对不上时，落位核对改用 LoadLibrary 的返回值判定。

        本机复现不出真实的写法差异（CI 上才有），所以这里让路径核对一律落空，
        用真实注入验证兜底：结果仍应是成功，并提醒路径写法不同。
        """
        with mock.patch.object(pipeline, "module_by_path", return_value=None):
            report = pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.2))
        self.assertTrue(report.ok, msg=report.render() + self.evidence())
        self.assertTrue(any("另一种写法" in warning for warning in report.warnings), msg=report.warnings)

    def test_repeat_inject_warns_about_refcount(self) -> None:
        pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.2))
        second = pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.2))
        self.assertTrue(
            any("已在目标中加载" in warning for warning in second.warnings),
            msg=second.render() + self.evidence(),
        )

    def test_eject_reports_refcount_then_succeeds(self) -> None:
        pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.2))
        pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.2))
        first = pipeline.eject(self.child.pid, self.dll)
        self.assertFalse(first.ok, msg="引用计数为 2 时，一次卸载不应该判成功")
        self.assertIn(
            "引用计数",
            first.failure.detail if first.failure else "",
            msg=first.render() + self.evidence(),
        )
        second = pipeline.eject(self.child.pid, self.dll)
        self.assertTrue(second.ok, msg=second.render() + self.evidence())
        gone = target.profile(self.child.pid).module_named(os.path.basename(self.dll))
        self.assertIsNone(gone, msg=self.evidence())


@unittest.skipIf(REASON is not None, REASON or "")
class FailurePathTest(unittest.TestCase):
    """失败必须被判为失败，并给出目标侧错误码。"""

    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="pyinj-")
        self.child = Child()

    def tearDown(self) -> None:
        self.child.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_missing_dependency_reports_126(self) -> None:
        pyd = os.path.join(os.path.dirname(psutil.__file__), "_psutil_windows.pyd")
        environment = {
            "SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"),
            "windir": os.environ.get("SystemRoot", r"C:\Windows"),
            "PATH": SYSTEM32,
            "TEMP": os.environ.get("TEMP", self.dir),
        }
        isolated = Child(
            command=[os.path.join(SYSTEM32, "timeout.exe"), "/t", "300", "/nobreak"], env=environment
        )
        try:
            report = pipeline.inject(
                InjectionRequest(pid=isolated.pid, dll_path=pyd, settle=0.2)
            )
            self.assertFalse(report.ok, msg=report.render())
            self.assertIsNotNone(report.failure)
            self.assertEqual(report.failure.code, 126, msg=report.render())
            self.assertTrue(isolated.alive())
        finally:
            isolated.close()

    def test_bitness_mismatch_blocks_in_precheck(self) -> None:
        pre = pipeline.precheck(self.child.pid, os.path.join(SYSWOW64, "winmm.dll"))
        if target.host_bits() != 64 or not os.path.isfile(os.path.join(SYSWOW64, "winmm.dll")):
            self.skipTest("本机没有 WOW64")
        self.assertFalse(pre.can_proceed)
        self.assertTrue(any("位数不符" in blocker for blocker in pre.blockers), msg=pre.blockers)

    def test_missing_process_blocks(self) -> None:
        pre = pipeline.precheck(999999, os.path.join(SYSTEM32, "winmm.dll"))
        self.assertFalse(pre.can_proceed)
        self.assertTrue(any("不存在" in blocker for blocker in pre.blockers), msg=pre.blockers)


@unittest.skipIf(REASON is not None, REASON or "")
class CrossBitnessTest(unittest.TestCase):
    """64 位工具注入 32 位目标。"""

    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="pyinj-")
        self.dll = os.path.join(SYSWOW64, "winmm.dll")
        if target.host_bits() != 64 or not os.path.isfile(self.dll):
            self.skipTest("本机没有 WOW64")
        self.child = Child(command=[os.path.join(SYSWOW64, "cmd.exe"), "/k"])

    def tearDown(self) -> None:
        self.child.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_inject_into_32bit_target(self) -> None:
        profile = target.profile(self.child.pid)
        self.assertEqual(profile.bits, 32)
        report = pipeline.inject(InjectionRequest(pid=self.child.pid, dll_path=self.dll, settle=0.3))
        self.assertTrue(report.ok, msg=report.render())
        self.assertEqual(report.target_bits, 32)
        module = target.profile(self.child.pid).module_named("winmm.dll")
        self.assertIsNotNone(module)
        self.assertLess(module.base, 1 << 32, msg="32 位模块的基址应该落在低 4GB")


if __name__ == "__main__":
    unittest.main()

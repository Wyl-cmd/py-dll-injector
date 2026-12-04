"""预检、护栏、配方注册表的单元测试（不注入任何进程）。"""

from __future__ import annotations

import os
import unittest

from py_dll_injector import guard, pe, pipeline, recipes, target
from py_dll_injector.pe import DllInfo
from py_dll_injector.pipeline import _check_dll
from py_dll_injector.report import PreCheckReport
from py_dll_injector.shellcode import DIAG_OK, ShellcodeError, call_export_stub, diag_stub
from py_dll_injector.target import TargetProfile

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def profile(**kwargs) -> TargetProfile:
    base = dict(pid=4242, name="demo.exe", image_path=r"C:\demo\demo.exe", bits=64)
    base.update(kwargs)
    return TargetProfile(**base)


class GuardTest(unittest.TestCase):
    def test_self_is_denied(self) -> None:
        self.assertTrue(guard.check_profile(profile(pid=os.getpid())).denied)

    def test_kernel_processes_denied(self) -> None:
        for name in ("lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "System"):
            self.assertTrue(guard.check_profile(profile(name=name)).denied, msg=name)

    def test_security_products_denied(self) -> None:
        for name in ("MsMpEng.exe", "avp.exe", "360tray.exe"):
            self.assertTrue(guard.check_profile(profile(name=name)).denied, msg=name)

    def test_protected_process_denied(self) -> None:
        self.assertTrue(guard.check_profile(profile(protected=True)).denied)

    def test_shell_requires_confirmation(self) -> None:
        verdict = guard.check_profile(profile(name="explorer.exe"))
        self.assertTrue(verdict.needs_confirmation)
        self.assertFalse(verdict.denied)

    def test_ordinary_process_allowed(self) -> None:
        self.assertEqual(guard.check_profile(profile()).level, guard.ALLOW)

    def test_pid_4_denied(self) -> None:
        self.assertTrue(guard.check_profile(profile(pid=4, name="System")).denied)


class SignaturePolicyPrecheckTest(unittest.TestCase):
    """目标开启「仅允许微软签名镜像」时，非可信签名的 DLL 必须在预检被阻断。"""

    def setUp(self) -> None:
        self.signed = os.path.join(SYSTEM32, "winmm.dll")
        if not os.path.isfile(self.signed):
            self.skipTest("没有 winmm.dll")

    def test_signed_dll_passes(self) -> None:
        info = pe.analyze(self.signed)
        report = PreCheckReport()
        _check_dll(info, profile(policies={"signature": True}), report, self.signed)
        self.assertTrue(report.can_proceed, msg=report.blockers)

    def test_unsigned_dll_blocked(self) -> None:
        probe = DllInfo(path=self.signed, bits=64, is_dll=True)
        original = pe.analyze
        try:
            from py_dll_injector import signature

            signature.verify = lambda path: signature.SignatureReport(  # type: ignore[assignment]
                "unsigned", 0x800B0100
            )
            report = PreCheckReport()
            _check_dll(probe, profile(policies={"signature": True}), report, self.signed)
        finally:
            pe.analyze = original
        self.assertFalse(report.can_proceed)
        self.assertTrue(any("不规避" in blocker for blocker in report.blockers), msg=report.blockers)


class DependencyTest(unittest.TestCase):
    def test_api_sets_are_ignored(self) -> None:
        info = DllInfo(path="x.dll", imports=["api-ms-win-core-file-l1-1-0.dll", "KERNEL32.dll"])
        missing = pipeline.missing_dependencies(info, profile())
        self.assertNotIn("api-ms-win-core-file-l1-1-0.dll", missing)
        self.assertNotIn("KERNEL32.dll", missing)

    def test_missing_dependency_reported(self) -> None:
        info = DllInfo(path="x.dll", imports=["绝对不存在的依赖.dll"])
        missing = pipeline.missing_dependencies(info, profile())
        self.assertEqual(missing, ["绝对不存在的依赖.dll"])

    def test_32bit_target_searches_syswow64(self) -> None:
        directories = pipeline._search_directories(profile(bits=32))
        self.assertTrue(any(dir.lower().endswith("syswow64") for dir in directories))


class RecipeRegistryTest(unittest.TestCase):
    def test_r1_registered(self) -> None:
        recipe = recipes.get("R1")
        self.assertIsNotNone(recipe)
        self.assertEqual(recipe.id, "R1")
        self.assertIn("LoadLibrary", recipe.name)

    def test_registry_returns_instances(self) -> None:
        for recipe in recipes.all_recipes():
            self.assertTrue(hasattr(recipe, "supports"))
            self.assertTrue(callable(recipe.run))

    def test_unknown_recipe(self) -> None:
        self.assertIsNone(recipes.get("R99"))


class ShellcodeTest(unittest.TestCase):
    def test_diag_stub_x64_shape(self) -> None:
        code = diag_stub(64, 0x1122334455667788, 0x8877665544332211)
        self.assertGreater(len(code), 40)
        self.assertIn(bytes.fromhex("48B88877665544332211"), code)  # mov rax, GetLastError
        self.assertEqual(code[-1], 0xC3)  # ret
        self.assertIn(bytes.fromhex("B8") + DIAG_OK.to_bytes(4, "little"), code)

    def test_diag_stub_x86_shape(self) -> None:
        code = diag_stub(32, 0x11223344, 0x55667788)
        self.assertGreater(len(code), 20)
        self.assertEqual(code[-1], 0xC3)
        self.assertIn(bytes.fromhex("8B442404"), code)  # mov eax, [esp+4]

    def test_bad_bits(self) -> None:
        with self.assertRaises(ShellcodeError):
            diag_stub(16, 0, 0)

    def test_call_export_stub(self) -> None:
        self.assertEqual(call_export_stub(64, 0x1122334455667788, 0)[-2:], b"\xFF\xE0")
        self.assertEqual(call_export_stub(32, 0x11223344, 0)[-2:], b"\xFF\xE0")


class LoaderReadyTest(unittest.TestCase):
    """加载器就绪以 kernel32 是否在链上为准，而不是「列表非空」。

    回归背景：进程刚启动的 2–3 毫秒内模块链还在建立，偶尔会枚举到不含 kernel32 的
    不完整列表；只看「非空」会让注入报「目标里没有加载 kernel32.dll」（偶发失败）。
    """

    @staticmethod
    def _modules(*names: str) -> list[target.Module]:
        return [target.Module(name=name, path=f"C:\\x\\{name}", base=0x180000000, size=0x1000) for name in names]

    def test_empty_is_not_ready(self) -> None:
        self.assertFalse(target.loader_ready([]))

    def test_partial_list_without_kernel32_is_not_ready(self) -> None:
        modules = self._modules("cmd.exe", "ntdll.dll")
        self.assertTrue(modules)
        self.assertFalse(target.loader_ready(modules))

    def test_kernel32_present_is_ready(self) -> None:
        self.assertTrue(target.loader_ready(self._modules("cmd.exe", "ntll.dll", "KERNEL32.DLL")))

    def test_name_match_is_case_insensitive(self) -> None:
        self.assertTrue(target.loader_ready(self._modules("kernel32.dll")))


class BitnessMappingTest(unittest.TestCase):
    def test_machine_constants(self) -> None:
        self.assertEqual(target.BITS_BY_MACHINE[0x014C], 32)
        self.assertEqual(target.BITS_BY_MACHINE[0x8664], 64)
        self.assertEqual(target.BITS_BY_MACHINE[0xAA64], 64)

    def test_integrity_names(self) -> None:
        self.assertEqual(target._integrity_name(0x2000), "中")
        self.assertEqual(target._integrity_name(0x3000), "高")
        self.assertEqual(target._integrity_name(0x2100), "中+")


if __name__ == "__main__":
    unittest.main()

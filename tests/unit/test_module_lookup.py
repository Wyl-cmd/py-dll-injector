"""模块查找与「模块没找到」诊断的单元测试（不注入任何进程）。"""

from __future__ import annotations

import os
import unittest
from unittest import mock

from py_dll_injector import diagnose, pipeline, target
from py_dll_injector.target import Module

SHORT = r"C:\PROGRA~1\Tool\x.dll"
LONG = r"C:\Program Files\Tool\x.dll"
LONG_KEY = "c:\\program files\\tool\\x.dll"
SHORT_KEY = "c:\\progra~1\\tool\\x.dll"


def module(path: str) -> Module:
    return Module(name=path.rsplit("\\", 1)[-1], path=path, base=0x180000000, size=0x1000)


class FindModuleTest(unittest.TestCase):
    """回归：CI 上加载成功却被判「模块没找到」，原因是同一个文件的路径写法不同。"""

    def setUp(self) -> None:
        # 用一张映射表模拟文件系统：短名展开成长名，其余路径原样返回
        real = {SHORT_KEY: LONG_KEY}
        patcher = mock.patch("os.path.realpath", side_effect=lambda path: real.get(os.path.normcase(path), path))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_exact_path_is_case_insensitive(self) -> None:
        found = target.find_module([module(LONG)], "c:\\PROGRAM FILES\\tool\\X.DLL")
        self.assertIsNotNone(found)
        self.assertEqual(found.path, LONG)

    def test_short_name_given_long_name_registered(self) -> None:
        found = target.find_module([module(LONG)], SHORT)
        self.assertIsNotNone(found)
        self.assertEqual(found.path, LONG)

    def test_long_name_given_short_name_registered(self) -> None:
        found = target.find_module([module(SHORT)], LONG)
        self.assertIsNotNone(found)
        self.assertEqual(found.path, SHORT)

    def test_same_file_name_elsewhere_is_not_a_match(self) -> None:
        self.assertIsNone(target.find_module([module(r"C:\Other\x.dll")], LONG))

    def test_without_name_mapping_short_and_long_stay_different(self) -> None:
        # 文件系统不认为它们是同一个文件时不能误判：映射表为空
        with mock.patch("os.path.realpath", side_effect=lambda path: path):
            self.assertIsNone(target.find_module([module(LONG)], SHORT))

    def test_network_paths_are_not_resolved(self) -> None:
        # 解析网络路径可能在对端不可达时卡住，所以只按原样比较
        self.assertIsNone(target.find_module([module(r"\\server\share\sub\x.dll")], r"\\server\share\x.dll"))

    def test_empty_list(self) -> None:
        self.assertIsNone(target.find_module([], LONG))


class ReturnedHandleTest(unittest.TestCase):
    """路径写法对不上时，用 LoadLibrary 的返回值（基址低 32 位）加文件名兜底。"""

    def test_base_low_bits_and_name_match(self) -> None:
        loaded = Module(name="x.dll", path=r"C:\别的写法\x.dll", base=0x00007FF812340000, size=0x1000)
        found = pipeline.module_by_returned_handle([loaded], LONG, 0x12340000)
        self.assertIs(found, loaded)

    def test_name_must_also_match(self) -> None:
        other = Module(name="y.dll", path=r"C:\y.dll", base=0x00007FF812340000, size=0x1000)
        self.assertIsNone(pipeline.module_by_returned_handle([other], LONG, 0x12340000))

    def test_no_exit_code(self) -> None:
        loaded = Module(name="x.dll", path=LONG, base=0x12340000, size=0x1000)
        self.assertIsNone(pipeline.module_by_returned_handle([loaded], LONG, None))


class MissingModuleDiagnosisTest(unittest.TestCase):
    """「加载函数没报错但模块没出现」要给出原因和现场，而不是「该错误码没有收录」。"""

    def test_exception_exit_code_is_explained(self) -> None:
        failure = diagnose.explain_missing_module("x.dll", [], 0xC0000005, [module(r"C:\Windows\a.dll")])
        self.assertIn("异常", failure.cause)
        self.assertIn("0xC0000005", failure.detail)
        self.assertIn("1 个模块", failure.detail)
        self.assertEqual(failure.api, "模块核对")

    def test_same_name_module_is_reported(self) -> None:
        other = module(r"C:\Other\x.dll")
        failure = diagnose.explain_missing_module("x.dll", [], 0x12340000, [other])
        self.assertIn("同名", failure.cause)
        self.assertIn(other.path, failure.detail)

    def test_same_base_other_name_is_reported(self) -> None:
        other = Module(name="y.dll", path=r"C:\y.dll", base=0x00007FF812340000, size=0x1000)
        failure = diagnose.explain_missing_module("x.dll", [], 0x12340000, [other])
        self.assertIn("基址低位相符", failure.detail)
        self.assertIn(r"C:\y.dll", failure.detail)

    def test_plain_exit_code_points_at_address(self) -> None:
        failure = diagnose.explain_missing_module("x.dll", ["a.dll"], 0x12340000, [])
        self.assertIn("没有真正完成加载", failure.cause)
        self.assertIn("0x12340000", failure.detail)
        self.assertIn("a.dll", failure.detail)

    def test_has_action(self) -> None:
        failure = diagnose.explain_missing_module("x.dll", [], None, [])
        self.assertTrue(failure.action)


if __name__ == "__main__":
    unittest.main()

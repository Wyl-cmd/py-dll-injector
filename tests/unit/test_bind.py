"""绑定层的单元测试：成功判定、按名称解析、调用记录。

这些测试会真的去解析系统模块里的导出，但不会调用任何有副作用的接口。
"""

from __future__ import annotations

import ctypes
import unittest
from ctypes import wintypes as wt
from typing import Any

from py_dll_injector.winapi import INVALID_HANDLE_VALUE, ApiUnavailable, api, define, is_success
from py_dll_injector.winapi._bind import PVOID, SIZE_T, SUCCESS_KINDS


class SuccessKindTest(unittest.TestCase):
    def test_bool(self) -> None:
        self.assertTrue(is_success("bool", 1))
        self.assertFalse(is_success("bool", 0))

    def test_handle(self) -> None:
        self.assertTrue(is_success("handle", 0x1234))
        self.assertFalse(is_success("handle", 0))
        self.assertFalse(is_success("handle", None))
        self.assertFalse(is_success("handle", INVALID_HANDLE_VALUE))

    def test_invalid_handle_is_pointer_width(self) -> None:
        """(HANDLE)-1 在 64 位上必须是 2**64-1，不能写成 -1。"""
        expected = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1
        self.assertEqual(INVALID_HANDLE_VALUE, expected)

    def test_ntstatus(self) -> None:
        self.assertTrue(is_success("ntstatus", 0))
        self.assertFalse(is_success("ntstatus", -1073741819))

    def test_dword(self) -> None:
        self.assertTrue(is_success("dword", 0))
        self.assertFalse(is_success("dword", 0xFFFFFFFF))

    def test_always(self) -> None:
        self.assertTrue(is_success("always", 0))

    def test_unknown_kind(self) -> None:
        with self.assertRaises(ValueError):
            is_success("nonsense", 1)
        with self.assertRaises(ValueError):
            define("Bogus", wt.BOOL, [], kind="nonsense")


class ResolutionTest(unittest.TestCase):
    def test_common_api_resolves(self) -> None:
        self.assertIn(api.CreateRemoteThread.module, ("kernel32", "kernelbase"))
        self.assertTrue(api.CreateRemoteThread.available())

    def test_kernelbase_only_export(self) -> None:
        """实测：SetProcessValidCallTargets 只在 KernelBase 里，不在 kernel32。"""
        self.assertEqual(api.SetProcessValidCallTargets.module, "kernelbase")

    def test_ntdll_export(self) -> None:
        self.assertEqual(api.NtQueryInformationProcess.module, "ntdll")

    def test_missing_api_is_reported_not_raised_by_available(self) -> None:
        decl = define("NoSuchExport_1234567890", wt.BOOL, [], modules=("kernel32",))
        self.assertFalse(decl.available())
        self.assertEqual(decl.module, "")

        def resolve() -> Any:
            return decl.fn

        # 只有真正去调用（取 fn）时才抛异常，调用方可以按需选择
        with self.assertRaises(ApiUnavailable) as ctx:
            resolve()
        self.assertIn("NoSuchExport_1234567890", str(ctx.exception))

    def test_missing_api_call_returns_result(self) -> None:
        decl = define("NoSuchExport_1234567890", wt.BOOL, [], modules=("kernel32",))
        result = decl.call()
        self.assertFalse(result.ok)
        self.assertIn("找不到 API", result.exception)

    def test_all_declared_kinds_are_valid(self) -> None:
        for name in dir(api):
            decl = getattr(api, name)
            if isinstance(decl, type(api.CreateRemoteThread)):
                self.assertIn(decl.kind, SUCCESS_KINDS, msg=name)


class CallRecordTest(unittest.TestCase):
    def test_real_call_records_duration(self) -> None:
        result = api.GetCurrentProcessId.call()
        self.assertTrue(result.ok)
        self.assertGreater(int(result.value), 0)
        self.assertGreaterEqual(result.duration_ms, 0.0)

    def test_module_recorded(self) -> None:
        result = api.GetCurrentProcessId.call()
        self.assertTrue(result.module)

    def test_argument_error_is_captured(self) -> None:
        """参数类型不对时不能抛到调用方，要变成一条失败记录。"""
        result = api.OpenProcess.call("不是数字", False, 0)
        self.assertFalse(result.ok)
        self.assertTrue(result.exception)

    def test_pointer_width_is_size_t(self) -> None:
        """lpNumberOfBytesWritten 是 SIZE_T*，声明成 DWORD* 会在 64 位下写坏栈。"""
        argtypes = api.WriteProcessMemory.argtypes
        self.assertIs(argtypes[3], SIZE_T)
        self.assertIs(argtypes[4]._type_, SIZE_T)
        self.assertIs(api.VirtualAllocEx.argtypes[2], SIZE_T)
        self.assertIs(api.VirtualAllocEx.restype, PVOID)


if __name__ == "__main__":
    unittest.main()

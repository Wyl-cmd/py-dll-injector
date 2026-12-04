"""阶段 4 的单元测试：远程调用桩、参数解析、日志通道命名。"""

from __future__ import annotations

import unittest

from py_dll_injector import diagnose, pipe, remote, shellcode
from py_dll_injector.target import TargetProfile


class CallStubTest(unittest.TestCase):
    def test_x64_reads_four_arguments_and_writes_result(self) -> None:
        stub = shellcode.call_stub(64, 0x1122334455667788, 2, 0xAAAA, 0xBBBB)
        self.assertIn(bytes.fromhex("49BA") + (0xAAAA).to_bytes(8, "little"), stub)       # mov r10, data
        self.assertIn(bytes.fromhex("48B8") + (0x1122334455667788).to_bytes(8, "little"), stub)
        self.assertIn(bytes.fromhex("49BA") + (0xBBBB).to_bytes(8, "little"), stub)       # mov r10, out
        self.assertIn(bytes.fromhex("498902"), stub)                                      # mov [r10], rax
        self.assertEqual(stub[-1], 0xC3)

    def test_x86_cdecl_cleans_stack(self) -> None:
        stub = shellcode.call_stub(32, 0x11223344, 2, 0x55667788, 0x99AABBCC, cdecl=True)
        self.assertIn(bytes.fromhex("83C408"), stub)      # add esp, 8
        stub = shellcode.call_stub(32, 0x11223344, 2, 0x55667788, 0x99AABBCC, cdecl=False)
        self.assertNotIn(bytes.fromhex("83C408"), stub)

    def test_too_many_arguments(self) -> None:
        with self.assertRaises(shellcode.ShellcodeError):
            shellcode.call_stub(64, 1, 5, 2, 3)


class ArgumentTest(unittest.TestCase):
    def test_parse_integers_and_strings(self) -> None:
        self.assertEqual(remote.parse_arguments("1, 0x10, hello, s:wide, a:ansi"),
                         [1, 16, "a:hello", "s:wide", "a:ansi"])
        self.assertEqual(remote.parse_arguments(""), [])

    def test_encode(self) -> None:
        profile = TargetProfile(pid=1, name="x", image_path="x", bits=64)
        self.assertEqual(remote.encode_argument(profile, 0x1122), bytes.fromhex("2211000000000000"))
        self.assertEqual(remote.encode_argument(profile, "s:ab"), "ab".encode("utf-16-le") + b"\x00\x00")
        self.assertEqual(remote.encode_argument(profile, "a:ab"), b"ab\x00")

    def test_unknown_prefix(self) -> None:
        profile = TargetProfile(pid=1, name="x", image_path="x", bits=32)
        with self.assertRaises(ValueError):
            remote.encode_argument(profile, "b:xx")


class ExitCodeTextTest(unittest.TestCase):
    def test_known_codes(self) -> None:
        self.assertIn("访问冲突", diagnose.describe_exit(0xC0000005))
        self.assertIn("栈溢出", diagnose.describe_exit(0xC00000FD))

    def test_unknown(self) -> None:
        self.assertIn("0x12345678", diagnose.describe_exit(0x12345678))
        self.assertIn("未知", diagnose.describe_exit(None))


class PipeNameTest(unittest.TestCase):
    def test_name(self) -> None:
        self.assertEqual(pipe.pipe_name(1234), "\\\\.\\pipe\\py-dll-injector-1234")


if __name__ == "__main__":
    unittest.main()

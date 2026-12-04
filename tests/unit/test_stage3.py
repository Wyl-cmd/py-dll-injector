"""阶段 3 的单元测试：桩的形状、推荐顺序、上下文偏移。"""

from __future__ import annotations

import ctypes
import unittest

from py_dll_injector import primitives, recommend, shellcode
from py_dll_injector.report import RecipeOption


class Stage3ShellcodeTest(unittest.TestCase):
    def test_ldr_stub_x64_shape(self) -> None:
        stub = shellcode.ldr_load_stub(64, 0x1122334455667788, 0x1111, 0x2222)
        self.assertIn(bytes.fromhex("48B88877665544332211"), stub)   # mov rax, LdrLoadDll
        self.assertIn(bytes.fromhex("49B8"), stub)                   # mov r8, &UNICODE_STRING
        self.assertIn(bytes.fromhex("49B9"), stub)                   # mov r9, &HANDLE
        self.assertIn(bytes.fromhex("FFD0"), stub)                   # call rax
        self.assertEqual(stub[-1], 0xC3)

    def test_ldr_stub_x86_pushes_four_args(self) -> None:
        stub = shellcode.ldr_load_stub(32, 0x11223344, 0x55667788, 0x99AABBCC)
        self.assertIn(bytes.fromhex("68") + (0x99AABBCC).to_bytes(4, "little"), stub)  # push &HANDLE
        self.assertIn(bytes.fromhex("68") + (0x55667788).to_bytes(4, "little"), stub)  # push &UNICODE_STRING
        self.assertIn(bytes.fromhex("6A00"), stub)
        self.assertEqual(stub[-1], 0xC3)

    def test_hijack_stub_returns_to_original_ip(self) -> None:
        stub = shellcode.hijack_stub(64, 0x1122334455667788, 0x1111, 0xDEADBEEFCAFEBABE)
        self.assertIn(bytes.fromhex("49BB") + (0xDEADBEEFCAFEBABE).to_bytes(8, "little"), stub)
        self.assertTrue(stub.endswith(bytes.fromhex("41FFE3")))      # jmp r11

    def test_hijack_stub_x86(self) -> None:
        stub = shellcode.hijack_stub(32, 0x11223344, 0x55667788, 0x99AABBCC)
        self.assertIn(bytes.fromhex("68") + (0x99AABBCC).to_bytes(4, "little"), stub)
        self.assertEqual(stub[-1], 0xC3)

    def test_loader_stub_x86_pushes_flags_first(self) -> None:
        """stdcall 参数从右往左压：先 flags，再 hFile，最后 path。"""
        stub = shellcode.loader_stub(32, 0x11223344, 0x55667788, 0x8)
        text = stub.hex().upper()
        flags_at = text.index("6808000000")
        file_at = text.index("6A00")
        path_at = text.index("50")
        self.assertLess(flags_at, file_at)
        self.assertLess(file_at, path_at)

    def test_bad_bits(self) -> None:
        for function in (shellcode.ldr_load_stub, shellcode.hijack_stub):
            with self.assertRaises(shellcode.ShellcodeError):
                function(16, 1, 2, 3)


class RecommendTest(unittest.TestCase):
    def test_running_order(self) -> None:
        options = [
            RecipeOption("R9", "x", True, ""), RecipeOption("R1", "x", True, ""),
            RecipeOption("R4", "x", True, ""), RecipeOption("R2", "x", True, ""),
        ]
        self.assertEqual([o.recipe_id for o in recommend.order(options)], ["R1", "R2", "R4", "R9"])

    def test_launch_order(self) -> None:
        options = [RecipeOption("R6", "x", True, ""), RecipeOption("R7", "x", True, "")]
        self.assertEqual([o.recipe_id for o in recommend.order(options, launch=True)], ["R7", "R6"])

    def test_unknown_last_and_reason(self) -> None:
        options = [RecipeOption("R99", "x", True, ""), RecipeOption("R1", "x", True, "")]
        self.assertEqual([o.recipe_id for o in recommend.order(options)][-1], "R99")
        self.assertTrue(recommend.reason("R1"))


class ContextLayoutTest(unittest.TestCase):
    """回归：x64 的 ContextFlags 在 0x30，写到偏移 0 会让 GetThreadContext 静默不填内容。"""

    def test_offsets(self) -> None:
        self.assertEqual(primitives.CONTEXT_FLAGS_OFFSET[64], 0x30)
        self.assertEqual(primitives.CONTEXT_FLAGS_OFFSET[32], 0x00)
        self.assertEqual(primitives.IP_OFFSET[64], 0xF8)
        self.assertEqual(primitives.IP_OFFSET[32], 0xB8)

    def test_read_current_thread_context(self) -> None:
        tid = ctypes.windll.kernel32.GetCurrentThreadId()
        handle = primitives.open_thread(tid)
        try:
            bits = ctypes.sizeof(ctypes.c_void_p) * 8
            context = primitives.ThreadContext(bits, False).read(handle)
            self.assertNotEqual(context.ip, 0, msg="读不到当前线程的指令指针（ContextFlags 偏移可能错了）")
        finally:
            primitives.close_handle(handle)

    def test_thread_enumeration(self) -> None:
        import os

        tids = primitives.threads_of(os.getpid())
        self.assertIn(ctypes.windll.kernel32.GetCurrentThreadId(), tids)


if __name__ == "__main__":
    unittest.main()

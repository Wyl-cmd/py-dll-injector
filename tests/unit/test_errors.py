"""错误码翻译的单元测试。"""

from __future__ import annotations

import unittest

from py_dll_injector.winapi import describe, format_code, normalize


class DescribeTest(unittest.TestCase):
    def test_known_win32_code(self) -> None:
        info = describe(5)
        self.assertEqual(info.code, 5)
        self.assertIn("拒绝访问", info.meaning)
        self.assertIn("管理员", info.action)
        self.assertFalse(info.is_ntstatus)

    def test_signature_policy_code(self) -> None:
        """577 是实测得到的：目标开启「仅允许微软签名镜像」后 LoadLibrary 的失败码。"""
        info = describe(577)
        self.assertEqual(info.code, 577)
        self.assertIn("签名", info.cause)
        self.assertIn("不规避", info.action)

    def test_dynamic_code_blocked_code(self) -> None:
        info = describe(1651)
        self.assertIn("ACG", info.cause)

    def test_ntstatus(self) -> None:
        info = describe(0xC0000005)
        self.assertTrue(info.is_ntstatus)
        self.assertIn("访问违例", info.meaning)

    def test_negative_ntstatus_is_normalized(self) -> None:
        """``c_long`` 接到的 NTSTATUS 可能是负数，必须归一成 32 位无符号再查表。"""
        info = describe(-1073741819)  # 0xC0000005
        self.assertEqual(info.code, 0xC0000005)
        self.assertIn("访问违例", info.meaning)

    def test_unknown_code_falls_back(self) -> None:
        info = describe(0x12345678)
        self.assertEqual(info.code, 0x12345678)
        self.assertTrue(info.meaning)
        self.assertTrue(info.cause)
        self.assertTrue(info.action)

    def test_normalize_tolerates_garbage(self) -> None:
        self.assertEqual(normalize(None), 0)
        self.assertEqual(normalize("5"), 5)
        self.assertEqual(normalize(-1), 0xFFFFFFFF)


class FormatTest(unittest.TestCase):
    def test_format_win32(self) -> None:
        self.assertEqual(format_code(5), "5 (0x00000005)")

    def test_format_ntstatus(self) -> None:
        self.assertEqual(format_code(0xC0000005), "3221225477 (0xC0000005)")

    def test_error_info_text(self) -> None:
        text = describe(5).text()
        self.assertIn("0x00000005", text)


if __name__ == "__main__":
    unittest.main()

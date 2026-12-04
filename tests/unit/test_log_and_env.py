"""日志与自检的测试。"""

from __future__ import annotations

import unittest

from py_dll_injector.environment import REQUIRED_APIS, collect
from py_dll_injector.log import CollectSink, Event, Logger, Severity


class LoggerTest(unittest.TestCase):
    def test_levels_are_filtered(self) -> None:
        sink = CollectSink()
        logger = Logger([sink], min_severity=Severity.INFO)
        logger.debug("step", "看不见")
        logger.info("step", "看得见")
        self.assertEqual(sink.messages(), ["看得见"])

    def test_fields_are_carried(self) -> None:
        sink = CollectSink()
        Logger([sink]).info("step", "写路径", pid=1234, bytes=64)
        self.assertEqual(sink.events[0].fields, {"pid": 1234, "bytes": 64})

    def test_render_is_readable(self) -> None:
        event = Event(severity=Severity.WARN, kind="guard", message="目标受保护", fields={"pid": 4})
        text = event.render()
        self.assertIn("WARN", text)
        self.assertIn("目标受保护", text)
        self.assertIn("pid=4", text)

    def test_render_hex_formats_big_numbers(self) -> None:
        event = Event(severity=Severity.INFO, kind="step", message="x", fields={"base": 0x7FFC12340000})
        self.assertIn("0x7FFC12340000", event.render())

    def test_to_dict_is_serializable(self) -> None:
        event = Event(severity=Severity.ERROR, kind="step", message="失败")
        data = event.to_dict()
        self.assertEqual(data["severity"], "ERROR")
        self.assertEqual(data["fields"], {})


class EnvironmentTest(unittest.TestCase):
    def test_required_apis_all_resolve(self) -> None:
        """任何一项解析不到，工具在阶段 1 就跑不起来，必须尽早暴露。"""
        report = collect()
        self.assertEqual(report.missing_required, [], msg=f"缺失: {report.missing_required}")

    def test_tool_bits(self) -> None:
        self.assertIn(collect().tool_bits, (32, 64))

    def test_render_mentions_sections(self) -> None:
        text = collect().render()
        for word in ("环境自检", "工具", "系统", "权限", "必需接口"):
            self.assertIn(word, text)

    def test_required_list_is_not_empty(self) -> None:
        self.assertGreater(len(REQUIRED_APIS), 20)


if __name__ == "__main__":
    unittest.main()

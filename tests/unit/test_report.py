"""结果模型的单元测试：重点是「成功分级」这条硬约束。"""

from __future__ import annotations

import json
import unittest

from py_dll_injector.report import (
    FAILED,
    PASSED,
    InjectionReport,
    Level,
    PreCheckReport,
    RecipeOption,
    Step,
)


class SuccessRuleTest(unittest.TestCase):
    def test_empty_report_is_not_success(self) -> None:
        self.assertFalse(InjectionReport().ok)

    def test_l0_never_counts_as_success(self) -> None:
        """线程创建成功只是 L0，不能判成功。"""
        report = InjectionReport()
        report.mark(Level.L0, PASSED)
        self.assertEqual(report.level, Level.L0)
        self.assertFalse(report.ok)

    def test_l1_is_success_by_default(self) -> None:
        report = InjectionReport()
        report.mark(Level.L1, PASSED)
        report.module_base = 0x7FFC12340000
        self.assertTrue(report.ok)

    def test_l2_requirement(self) -> None:
        report = InjectionReport(min_success_level=Level.L2)
        report.mark(Level.L1, PASSED)
        self.assertFalse(report.ok)
        report.mark(Level.L2, PASSED)
        self.assertTrue(report.ok)

    def test_failure_beats_level(self) -> None:
        report = InjectionReport()
        report.mark(Level.L1, PASSED)
        report.fail("CreateRemoteThread", 5)
        self.assertFalse(report.ok)

    def test_failed_mark_does_not_raise_level(self) -> None:
        report = InjectionReport()
        report.mark(Level.L3, FAILED)
        self.assertEqual(report.level, Level.NONE)

    def test_level_ordering(self) -> None:
        self.assertLess(Level.L1, Level.L3)
        self.assertGreater(Level.NONE, -2)


class FailureTest(unittest.TestCase):
    def test_failure_carries_cause_and_action(self) -> None:
        report = InjectionReport()
        failure = report.fail("OpenProcess", 5, "打开目标失败")
        self.assertIn("管理员", failure.action)
        text = report.render()
        self.assertIn("失败", text)
        self.assertIn("原因", text)
        self.assertIn("处置", text)
        self.assertIn("打开目标失败", text)


class SerializationTest(unittest.TestCase):
    def test_json_roundtrip(self) -> None:
        report = InjectionReport(recipe="R1", recipe_id="R1", pid=4321, target="a.exe", dll="b.dll")
        report.mark(Level.L3, PASSED)
        report.add_step(Step(name="打开目标", ok=True, api="OpenProcess", module="kernel32", duration_ms=0.4))
        data = json.loads(report.to_json())
        self.assertTrue(data["ok"])
        self.assertEqual(data["level"], "L3")
        self.assertEqual(data["level_title"], "稳定观察")
        self.assertEqual(data["steps"][0]["api"], "OpenProcess")
        self.assertEqual(data["validation"], {"L3": PASSED})

    def test_hex_fields(self) -> None:
        report = InjectionReport(module_base=0x7FFC12340000)
        data = report.to_dict()
        self.assertEqual(data["module_base_hex"], "0x7FFC12340000")

    def test_render_mentions_verdict_and_level(self) -> None:
        report = InjectionReport()
        report.mark(Level.L1, PASSED)
        text = report.render()
        self.assertIn("注入结果：成功", text)
        self.assertIn("L1 模块落位", text)


class StepTest(unittest.TestCase):
    def test_error_step_render(self) -> None:
        step = Step(name="写入路径", ok=False, api="WriteProcessMemory", error=299)
        text = step.render()
        self.assertIn("!!", text)
        self.assertIn("299", text)

    def test_dict_omits_empty_fields(self) -> None:
        data = Step(name="x", ok=True).to_dict()
        self.assertEqual(data, {"name": "x", "ok": True})


class PreCheckTest(unittest.TestCase):
    def test_block_sets_can_proceed_false(self) -> None:
        report = PreCheckReport()
        self.assertTrue(report.can_proceed)
        report.block("位数不符")
        self.assertFalse(report.can_proceed)
        self.assertIn("位数不符", report.render())

    def test_best_recipe_skips_unusable(self) -> None:
        report = PreCheckReport(
            recipes=[
                RecipeOption("R1", "经典注入", False, "目标禁止新建线程"),
                RecipeOption("R4", "线程劫持", True, ""),
            ]
        )
        best = report.best_recipe()
        self.assertIsNotNone(best)
        self.assertEqual(best.recipe_id, "R4")

    def test_no_usable_recipe(self) -> None:
        report = PreCheckReport(recipes=[RecipeOption("R1", "经典注入", False, "位数不符")])
        self.assertIsNone(report.best_recipe())

    def test_json(self) -> None:
        report = PreCheckReport(warnings=["非管理员"])
        data = json.loads(report.to_json())
        self.assertTrue(data["can_proceed"])
        self.assertEqual(data["warnings"], ["非管理员"])


if __name__ == "__main__":
    unittest.main()

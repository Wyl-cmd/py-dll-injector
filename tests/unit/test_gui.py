"""界面冒烟测试：窗口能建、进程列表能刷新（没有窗口环境时跳过）。"""

from __future__ import annotations

import tkinter
import unittest

from py_dll_injector import gui


class GuiSmokeTest(unittest.TestCase):
    def test_window_builds_and_lists_processes(self) -> None:
        try:
            root = tkinter.Tk()
        except tkinter.TclError as exc:
            self.skipTest(f"没有可用的窗口环境：{exc}")
        try:
            root.withdraw()
            app = gui.Application(root)
            app.refresh()
            self.assertGreaterEqual(len(app.rows), 1)
            self.assertIn(str(app.rows[0].pid), app.processes.item(app.processes.get_children()[0], "values"))
            app.close()
        finally:
            try:
                root.destroy()
            except tkinter.TclError:
                pass

    def test_parse_recipe_label(self) -> None:
        """界面从列表里取配方 ID 的方式（"[可用] R1 …"）。"""
        label = "[可用] R1 CreateRemoteThread + LoadLibraryW：默认"
        self.assertEqual(label.split()[1], "R1")


if __name__ == "__main__":
    unittest.main()

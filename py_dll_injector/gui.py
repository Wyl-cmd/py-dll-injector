"""图形界面（tkinter）：进程 → DLL → 预检 → 配方 → 执行 → 结果 / 日志。

界面只在主线程碰控件；注入、预检、卸载都放到后台线程，结果通过队列回到主线程，
所以注入期间窗口仍然可以操作。
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import history, pipe, pipeline, target
from .pipeline import InjectionRequest


class Application:
    """主窗口。"""

    def __init__(self, root: tk.Tk, preselect: int = 0) -> None:
        self.root = root
        self.root.title("py-dll-injector")
        self.root.geometry("1100x720")
        self.preselect = preselect
        self.pid = preselect
        self.rows: list[target.ProcessRow] = []
        self.options: list = []
        self.results: queue.Queue = queue.Queue()
        self.log_server: pipe.LogServer | None = None
        self._build()

    # ---------------------------------------------------------------- 界面
    def _build(self) -> None:
        toolbar = ttk.Frame(self.root, padding=6)
        toolbar.pack(fill=tk.X)
        ttk.Button(toolbar, text="刷新进程", command=self.refresh).pack(side=tk.LEFT)
        ttk.Label(toolbar, text="搜索").pack(side=tk.LEFT, padx=(10, 4))
        self.search = tk.StringVar()
        entry = ttk.Entry(toolbar, textvariable=self.search, width=24)
        entry.pack(side=tk.LEFT)
        entry.bind("<Return>", lambda event: self.refresh())
        self.status = tk.StringVar(value="就绪")
        ttk.Label(toolbar, textvariable=self.status).pack(side=tk.RIGHT)

        paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))

        left = ttk.Frame(paned)
        paned.add(left, weight=3)
        columns = ("pid", "bits", "session", "name", "path")
        self.processes = ttk.Treeview(left, columns=columns, show="headings", selectmode="browse")
        for key, title, width in (
            ("pid", "PID", 70), ("bits", "位数", 50), ("session", "会话", 50),
            ("name", "名称", 160), ("path", "路径", 320),
        ):
            self.processes.heading(key, text=title)
            self.processes.column(key, width=width, anchor=tk.W)
        scroll = ttk.Scrollbar(left, orient=tk.VERTICAL, command=self.processes.yview)
        self.processes.configure(yscrollcommand=scroll.set)
        self.processes.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.processes.bind("<<TreeviewSelect>>", self._on_select)

        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(right, weight=2)

        dll_frame = ttk.LabelFrame(right, text="DLL", padding=6)
        dll_frame.pack(fill=tk.X)
        self.dll = tk.StringVar()
        ttk.Entry(dll_frame, textvariable=self.dll).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(dll_frame, text="浏览…", command=self.browse).pack(side=tk.LEFT, padx=4)

        recipe_frame = ttk.LabelFrame(right, text="预检与配方", padding=6)
        recipe_frame.pack(fill=tk.BOTH, expand=True, pady=6)
        self.recipe_list = tk.Listbox(recipe_frame, height=8)
        self.recipe_list.pack(fill=tk.BOTH, expand=True)
        buttons = ttk.Frame(recipe_frame)
        buttons.pack(fill=tk.X, pady=(6, 0))
        ttk.Button(buttons, text="预检", command=self.precheck).pack(side=tk.LEFT)
        ttk.Button(buttons, text="注入", command=self.inject).pack(side=tk.LEFT, padx=4)
        ttk.Button(buttons, text="卸载", command=self.eject).pack(side=tk.LEFT)
        ttk.Button(buttons, text="跟踪日志", command=self.toggle_logs).pack(side=tk.RIGHT)

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))
        self.result_text = self._text_tab("结果")
        self.log_text = self._text_tab("日志")
        self.precheck_text = self._text_tab("预检详情")

    def _text_tab(self, title: str) -> tk.Text:
        frame = ttk.Frame(self.notebook)
        text = tk.Text(frame, height=10, wrap=tk.WORD)
        scroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.notebook.add(frame, text=title)
        return text

    # ---------------------------------------------------------------- 数据
    def refresh(self) -> None:
        keyword = self.search.get().strip().lower()
        try:
            rows = target.list_processes()
        except Exception as exc:  # noqa: BLE001 - 界面要给出提示而不是崩溃
            self.status.set(f"枚举进程失败：{exc}")
            return
        if keyword:
            rows = [row for row in rows if keyword in row.name.lower() or keyword in row.image_path.lower()
                    or keyword == str(row.pid)]
        self.rows = rows
        self.processes.delete(*self.processes.get_children())
        selected = None
        for row in rows:
            item = self.processes.insert(
                "", tk.END, values=(row.pid, row.bits, row.session_id, row.name, row.image_path)
            )
            if self.pid and row.pid == self.pid:
                selected = item
        if selected:
            self.processes.selection_set(selected)
            self.processes.see(selected)
        self.status.set(f"共 {len(rows)} 个进程")

    def _on_select(self, event=None) -> None:  # noqa: ANN001, ARG002
        selection = self.processes.selection()
        if not selection:
            return
        values = self.processes.item(selection[0], "values")
        self.pid = int(values[0])
        self.status.set(f"已选择 {values[3]}（pid {self.pid}，{values[1]} 位）")

    def browse(self) -> None:
        path = filedialog.askopenfilename(title="选择 DLL", filetypes=[("DLL", "*.dll"), ("所有文件", "*.*")])
        if path:
            self.dll.set(path)

    # ---------------------------------------------------------------- 操作
    def precheck(self) -> None:
        if not self._require_selection():
            return
        pid, dll = self.pid, self.dll.get().strip()

        def work() -> None:
            try:
                report = pipeline.precheck(pid, dll)
                self.results.put(("precheck", report))
            except Exception as exc:  # noqa: BLE001
                self.results.put(("error", str(exc)))

        self.status.set("预检中…")
        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, self._poll)

    def inject(self) -> None:
        if not self._require_selection():
            return
        pid, dll = self.pid, self.dll.get().strip()
        method = "auto"
        selection = self.recipe_list.curselection()
        if selection:
            label = self.recipe_list.get(selection[0])
            if "[可用]" in label:
                method = label.split()[1]

        def work() -> None:
            try:
                report = pipeline.inject(InjectionRequest(pid=pid, dll_path=dll, method=method, settle=1.0))
                history.record(report)
                self.results.put(("report", report))
            except Exception as exc:  # noqa: BLE001
                self.results.put(("error", str(exc)))

        self.status.set(f"注入中（{method}）…")
        self._write(self.result_text, f"注入 pid {pid}，方式 {method}\n")
        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, self._poll)

    def eject(self) -> None:
        if not self._require_selection():
            return
        pid, dll = self.pid, self.dll.get().strip()

        def work() -> None:
            try:
                report = pipeline.eject(pid, dll)
                history.record(report)
                self.results.put(("report", report))
            except Exception as exc:  # noqa: BLE001
                self.results.put(("error", str(exc)))

        self.status.set("卸载中…")
        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, self._poll)

    def toggle_logs(self) -> None:
        if self.log_server is not None:
            self.log_server.stop()
            self.log_server = None
            self.status.set("已停止跟踪日志")
            return
        if not self.pid:
            messagebox.showinfo("提示", "先在左边选择一个目标进程")
            return
        self.log_server = pipe.LogServer(self.pid, lambda line: self.results.put(("log", line))).start()
        self.status.set(f"跟踪 pid {self.pid} 的日志")

    # ---------------------------------------------------------------- 结果
    def _poll(self) -> None:
        while True:
            try:
                kind, payload = self.results.get_nowait()
            except queue.Empty:
                break
            if kind == "report":
                self._show_report(payload)
            elif kind == "precheck":
                self._show_precheck(payload)
            elif kind == "log":
                self._write(self.log_text, f"{payload}\n")
            else:
                self.status.set("失败")
                self._write(self.result_text, f"{payload}\n")
        if not self.results.empty():
            self.root.after(100, self._poll)

    def _show_report(self, report) -> None:  # noqa: ANN001
        self.status.set("成功" if report.ok else "失败")
        self._write(self.result_text, report.render() + "\n")
        self.notebook.select(0)

    def _show_precheck(self, report) -> None:  # noqa: ANN001
        self.recipe_list.delete(0, tk.END)
        self.options = list(report.recipes)
        for option in report.recipes:
            mark = "[可用]" if option.usable else "[不可用]"
            self.recipe_list.insert(tk.END, f"{mark} {option.recipe_id} {option.name}：{option.reason}")
        self.status.set("可以注入" if report.can_proceed else "预检未通过")
        lines = ["可以注入" if report.can_proceed else "不能注入"]
        lines += [f"阻断：{item}" for item in report.blockers]
        lines += [f"警告：{item}" for item in report.warnings]
        if report.dll:
            info = report.dll
            lines.append(f"DLL：{info.get('path', '')}（{info.get('bits', '?')} 位，导出 {info.get('exports', 0)} 个）")
        self._write(self.precheck_text, "\n".join(lines) + "\n")
        self.notebook.select(2)

    def _write(self, widget: tk.Text, text: str) -> None:
        widget.insert(tk.END, text)
        widget.see(tk.END)

    def _require_selection(self) -> bool:
        if not self.pid:
            messagebox.showinfo("提示", "先在左边选择一个目标进程")
            return False
        if not self.dll.get().strip():
            messagebox.showinfo("提示", "先选择要注入的 DLL")
            return False
        return True

    def close(self) -> None:
        if self.log_server is not None:
            self.log_server.stop()
        self.root.destroy()


def main(pid: int = 0) -> int:
    """打开界面。返回进程退出码。"""
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise SystemExit(f"无法创建窗口：{exc}") from exc
    app = Application(root, preselect=pid)
    root.protocol("WM_DELETE_WINDOW", app.close)
    root.mainloop()
    return 0

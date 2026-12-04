"""R8：SetWindowsHookEx——借系统的钩子机制把 DLL 加载进目标。

跨进程钩子的回调必须在 DLL 里，所以要求 DLL 导出 ``PyInjector_HookProc``。
钩子触发、模块出现之后，再用一次远程 LoadLibraryW 把引用计数加上，才能安全地卸掉钩子
（否则撤钩时模块会被卸载）。
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes as wt

from .. import primitives
from ..primitives import Allocation, PrimitiveError
from ..report import PASSED, Level
from ..target import host_bits
from ..winapi import api
from .base import InjectionFailure, Recipe, RecipeContext, register
from .common import mark_l0_skipped

WH_GETMESSAGE = 3
WM_NULL = 0
ENUM_WINDOWS_PROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)


@register
class HookInjection(Recipe):
    id = "R8"
    name = "SetWindowsHookEx（系统钩子加载）"
    entry = "由系统的钩子机制加载 DLL"
    transfer = "钩子回调"
    timing = "运行中"
    traces = "钩子链新增一项；模块表新增一项；钩子被撤掉后只剩模块"

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        if ctx.launch is not None:
            return (False, "R8 用于运行中的目标")
        if ctx.bits != host_bits():
            return (False, "钩子要求 DLL 与目标同位数；跨位数钩子没有验证")
        if "PyInjector_HookProc" not in ctx.dll.exports:
            return (False, "DLL 没有导出 PyInjector_HookProc（跨进程钩子的回调必须在 DLL 里）")
        if _window_thread(ctx.profile.pid, ctx.profile) is None:
            return (False, "目标里没有带消息循环的窗口线程（钩子只在有窗口的进程里有效）")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        tid = _window_thread(ctx.profile.pid, ctx.profile)
        if tid is None:
            raise InjectionFailure("SetWindowsHookEx", 0, "找不到目标的窗口线程")

        loaded = api.LoadLibraryW.call(ctx.dll_path)
        if not loaded.ok:
            raise InjectionFailure("LoadLibraryW", loaded.error, "在工具进程里加载 DLL 以取钩子回调地址失败")
        module = int(loaded.value)
        try:
            proc = api.GetProcAddress.call(module, b"PyInjector_HookProc")
            if not proc.ok:
                raise InjectionFailure("GetProcAddress", proc.error, "DLL 里没有 PyInjector_HookProc")
            hook = api.SetWindowsHookExW.call(WH_GETMESSAGE, proc.value, module, tid)
            if not hook.ok:
                raise InjectionFailure("SetWindowsHookEx", hook.error, f"给线程 {tid} 安装钩子失败")
            hook_handle = int(hook.value)
            hooked = True
            try:
                mark_l0_skipped(ctx, "钩子没有独立的远程线程，落位由 L1 核对")
                api.PostThreadMessageW.call(tid, WM_NULL, 0, 0)
                module_found = primitives.wait_module(ctx.profile, ctx.dll_path, ctx.timeout)
                if module_found is None:
                    raise InjectionFailure(
                        "SetWindowsHookEx", 0, "钩子已安装，但 DLL 没有出现在目标里：窗口线程可能已经退出"
                    )
                # 加引用计数，之后才能安全撤钩
                if not self._hold_reference(ctx):
                    ctx.txn.notes.append("未能通过远程调用增加引用计数：钩子保留未移除")
                    hooked = False
                    return
            finally:
                if hooked:
                    if not api.UnhookWindowsHookEx.call(hook_handle).ok:
                        ctx.txn.notes.append("撤销钩子失败，钩子保留到工具退出")
        finally:
            api.FreeLibrary.call(module)

    def _hold_reference(self, ctx: RecipeContext) -> bool:
        """远程调用一次 LoadLibraryW：引用计数加一，撤钩后模块仍留在目标里。"""
        try:
            load_library = primitives.remote_export(ctx.profile, "kernel32.dll", "LoadLibraryW")
        except PrimitiveError:
            return False
        data = ctx.dll_path_bytes()
        try:
            address = primitives.allocate(ctx.handle, len(data), "DLL 路径")
        except PrimitiveError:
            return False
        allocation = Allocation(address=address, size=len(data), purpose="DLL 路径")
        ctx.txn.note_allocation(allocation)
        try:
            primitives.write(ctx.handle, address, data)
            thread = primitives.create_remote_thread(ctx.handle, load_library, address)
        except PrimitiveError:
            primitives.free_quietly(ctx.handle, allocation, ctx.txn.notes)
            return False
        ctx.txn.note_thread(thread.tid)
        try:
            thread = primitives.wait_thread(thread, ctx.timeout)
        finally:
            primitives.free_quietly(ctx.handle, allocation, ctx.txn.notes)
            primitives.close_handle(thread.handle)
        ctx.report.exit_code = thread.exit_code
        if thread.status == "ok" and thread.exit_code:
            ctx.report.mark(Level.L0, PASSED)
            return True
        return False


def _window_thread(pid: int, profile) -> int | None:
    """目标进程里第一个拥有窗口的线程。

    直接用 ``GetWindowThreadProcessId`` 给出的 PID 判断归属，不依赖线程列表：
    目标进程繁忙时 Toolhelp 的线程快照可能拿不到，用线程列表判断会误判成「没有窗口」。
    """
    del profile
    found: list[int] = []

    def callback(hwnd, lparam):  # noqa: ANN001, ARG001 - 回调签名由系统固定
        owner = wt.DWORD(0)
        thread = api.GetWindowThreadProcessId.call(hwnd, ctypes.byref(owner))
        if thread.ok and int(owner.value) == pid and int(thread.value):
            found.append(int(thread.value))
            return False
        return True

    callback_ref = ENUM_WINDOWS_PROC(callback)
    api.EnumWindows.call(callback_ref, 0)
    return found[0] if found else None

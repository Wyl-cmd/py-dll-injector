"""R1：CreateRemoteThread + LoadLibraryW，最稳的默认配方。"""

from __future__ import annotations

import os

from .. import primitives
from ..primitives import Allocation, PrimitiveError
from ..report import PASSED, Level
from .base import InjectionFailure, Recipe, RecipeContext, register


@register
class ClassicThread(Recipe):
    id = "R1"
    name = "CreateRemoteThread + LoadLibraryW"
    entry = "磁盘路径交给目标自己的加载器"
    transfer = "新建远程线程"
    timing = "运行中"
    traces = "新线程（起始地址在 kernel32 内）；模块表新增一项；路径缓冲（用后释放）"

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        if not os.path.isfile(ctx.dll_path):
            return (False, "DLL 不在磁盘上（该配方需要目标能按路径加载）")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        try:
            load_library = primitives.remote_export(ctx.profile, "kernel32.dll", "LoadLibraryW")
        except PrimitiveError as exc:
            raise InjectionFailure(exc.api, exc.code, exc.detail) from exc
        ctx.logger.debug("step", "取得目标侧 LoadLibraryW", address=load_library)

        data = ctx.dll_path_bytes()
        address = primitives.allocate(ctx.handle, len(data), "DLL 路径")
        allocation = ctx.txn.note_allocation(Allocation(address=address, size=len(data), purpose="DLL 路径"))
        try:
            primitives.write(ctx.handle, address, data)
            ctx.logger.debug("step", "写入 DLL 路径", bytes=len(data), address=address)
            thread = primitives.run_remote_thread(ctx.handle, load_library, address, ctx.timeout)
        finally:
            primitives.free_quietly(ctx.handle, allocation, ctx.txn.notes)

        ctx.txn.note_thread(thread.tid)
        if thread.status == "timeout":
            raise InjectionFailure(
                "WaitForSingleObject",
                0,
                f"远程线程 {thread.tid} 在 {ctx.timeout:g} 秒内没有结束：DllMain 可能在做重活或卡在加载器锁上",
            )
        if thread.status != "ok" or thread.exit_code is None:
            raise InjectionFailure("GetExitCodeThread", 0, "拿不到远程线程的退出码")

        code = thread.exit_code
        ctx.report.exit_code = code
        ctx.logger.debug("step", "远程线程结束", tid=thread.tid, exit_code=code)
        # 不能用数值判断成败：退出码只有 32 位，成功加载的模块句柄低位可能带最高位
        # （实测 0xA2DB0000 就是 winmm.dll 的基址低位，看起来像 NTSTATUS）。
        # 退出码只用来区分「明确失败（0）」与「可能成功」，最终由 L1 模块核对裁决。
        if code == 0:
            raise InjectionFailure("LoadLibraryW", 0, "LoadLibraryW 返回空", diagnose=True)

        ctx.report.mark(Level.L0, PASSED)

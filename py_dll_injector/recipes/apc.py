"""R5：APC 注入——把 LoadLibraryW 作为 APC 投给目标里处于可警醒等待的线程。"""

from __future__ import annotations

from .. import primitives
from ..primitives import Allocation, PrimitiveError
from ..target import host_bits
from .base import InjectionFailure, Recipe, RecipeContext, register
from .common import keep_allocation, mark_l0_skipped, remote_load_library


@register
class ApcInjection(Recipe):
    id = "R5"
    name = "APC 注入（QueueUserAPC + LoadLibraryW）"
    entry = "磁盘路径交给目标自己的加载器"
    transfer = "投递给处于可警醒等待的线程"
    timing = "运行中"
    traces = "无新线程；路径缓冲在 APC 执行前不能释放；模块表新增一项"

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        if ctx.launch is not None:
            return (False, "R5 用于运行中的目标")
        if ctx.bits != host_bits():
            # 跨位数投递 APC 在 API 层会返回成功，但执行行为没有验证，按不支持处理
            return (False, "跨位数投递 APC 的行为没有验证，按不支持处理（请用 32 位工具注入 32 位目标）")
        try:
            if not primitives.threads_of(ctx.profile.pid):
                return (False, "目标里没有可投递的线程")
        except PrimitiveError as exc:
            return (False, f"枚举线程失败：{exc}")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        load_library = remote_load_library(ctx)
        data = ctx.dll_path_bytes()
        address = primitives.allocate(ctx.handle, len(data), "APC 参数（DLL 路径）")
        allocation = Allocation(address=address, size=len(data), purpose="APC 参数（DLL 路径）")
        ctx.txn.note_allocation(allocation)
        primitives.write(ctx.handle, address, data)

        threads = primitives.threads_of(ctx.profile.pid)
        queued = 0
        for tid in threads:
            try:
                primitives.queue_apc(tid, load_library, address)
                queued += 1
            except PrimitiveError:
                continue
        if not queued:
            primitives.free_quietly(ctx.handle, allocation, ctx.txn.notes)
            raise InjectionFailure("QueueUserAPC", 0, "没有任何线程接受 APC（目标可能已退出）")

        mark_l0_skipped(ctx, "APC 没有独立的远程线程，落位由 L1 核对")
        module = primitives.wait_module(ctx.profile, ctx.dll_path, ctx.timeout)
        if module is None:
            keep_allocation(ctx, allocation, "APC 可能还会执行，释放参数会让目标崩溃")
            raise InjectionFailure(
                "QueueUserAPC",
                0,
                f"已向 {queued} 个线程投递 APC，但 {ctx.timeout:g} 秒内 DLL 没有出现："
                "目标里可能没有处于可警醒等待的线程（SleepEx / WaitForSingleObjectEx 等）",
            )
        ctx.txn.notes.append(f"APC 已投递给 {queued} 个线程")

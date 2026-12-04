"""R4：线程劫持——挂起一个已有线程，把指令指针改到桩上，执行完自动回到原处。"""

from __future__ import annotations

from .. import primitives, shellcode
from ..primitives import (
    PAGE_EXECUTE_READ,
    THREAD_GET_CONTEXT,
    THREAD_QUERY_INFORMATION,
    THREAD_SET_CONTEXT,
    THREAD_SUSPEND_RESUME,
    Allocation,
    PrimitiveError,
    ThreadContext,
)
from ..target import host_bits
from .base import InjectionFailure, Recipe, RecipeContext, register
from .common import keep_allocation, mark_l0_skipped, remote_load_library

THREAD_ACCESS = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION


@register
class ThreadHijack(Recipe):
    id = "R4"
    name = "线程劫持（改写已有线程的上下文）"
    entry = "磁盘路径交给目标自己的加载器"
    transfer = "挂起一个已有线程，改指令指针到桩，执行完跳回原处"
    timing = "运行中"
    traces = "无新线程；某个线程短暂挂起；私有内存里一小段会跳回原处的桩"

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        if ctx.launch is not None:
            return (False, "R4 用于运行中的目标")
        try:
            if not primitives.threads_of(ctx.profile.pid):
                return (False, "目标里没有可挂起的线程")
        except PrimitiveError as exc:
            return (False, f"枚举线程失败：{exc}")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        load_library = remote_load_library(ctx)
        cross = ctx.bits != host_bits()
        threads = primitives.threads_of(ctx.profile.pid)
        if not threads:
            raise InjectionFailure("线程劫持", 0, "目标里没有可挂起的线程")
        mark_l0_skipped(ctx, "线程劫持没有独立的远程线程，落位由 L1 核对")
        failures: list[str] = []
        for tid in threads:
            try:
                if self._hijack(ctx, tid, load_library, cross):
                    return
                failures.append(f"线程 {tid}：桩执行后模块仍未出现")
            except (PrimitiveError, OSError) as exc:
                failures.append(f"线程 {tid}：{exc}")
        detail = f"已尝试目标里全部 {len(threads)} 个线程，都没有成功：{'；'.join(failures[:4])}"
        raise InjectionFailure("线程劫持", 0, detail, diagnose=True)

    def _hijack(self, ctx: RecipeContext, tid: int, load_library: int, cross: bool) -> bool:
        handle = primitives.open_thread(tid, THREAD_ACCESS)
        try:
            primitives.suspend_thread(handle, cross)
            try:
                context = ThreadContext(ctx.bits, cross).read(handle)
                return_ip = context.ip
                if not return_ip:
                    raise PrimitiveError("GetThreadContext", 0, "线程的指令指针为 0")

                path_data = ctx.dll_path_bytes()
                # 桩的长度与地址取值无关，先按占位算长度，再写真实地址
                stub_length = len(shellcode.hijack_stub(ctx.bits, load_library, 0, return_ip))
                size = stub_length + len(path_data) + 16
                address = primitives.allocate(ctx.handle, size, "线程劫持桩")
                allocation = Allocation(address=address, size=size, purpose="线程劫持桩")
                ctx.txn.note_allocation(allocation)
                path_address = address + stub_length
                stub = shellcode.hijack_stub(ctx.bits, load_library, path_address, return_ip)
                primitives.write(ctx.handle, address, stub)
                primitives.write(ctx.handle, path_address, path_data)
                primitives.protect(ctx.handle, address, len(stub), PAGE_EXECUTE_READ)

                context.ip = address
                context.write(handle)
            finally:
                primitives.resume_thread(handle)
        finally:
            primitives.close_handle(handle)

        module = primitives.wait_module(ctx.profile, ctx.dll_path, ctx.timeout)
        if module is None:
            keep_allocation(ctx, allocation, "桩可能还会被执行，释放会让目标崩溃")
            return False
        ctx.txn.notes.append(f"被劫持的线程：{tid}（已恢复执行）")
        return True

"""R6 / R7：启动时注入。

挂起创建的进程里 PEB 的加载器链还没建立、kernel32 也还没映射，所以不能用
``LoadLibraryW``；这里用扫描到的 ``ntdll!LdrLoadDll`` 直接让加载器加载 DLL。

- R6 Early Bird：把调用 ``LdrLoadDll`` 的桩作为 APC 投给主线程，恢复后由加载器在
  初始化阶段执行（发生在入口点之前）。
- R7 启动并注入：在挂起状态下建一个远程线程执行同一段桩，然后再恢复主线程。
"""

from __future__ import annotations

import struct

from .. import primitives, shellcode
from ..primitives import Allocation
from ..report import PASSED, SKIPPED, Level
from ..target import host_bits
from ..winapi import api
from .base import InjectionFailure, Recipe, RecipeContext, register
from .common import keep_allocation


def _build_payload(ctx: RecipeContext) -> tuple[int, Allocation]:
    """在目标里写好「调用 LdrLoadDll」的桩与参数块，返回桩的入口地址。"""
    if not ctx.ldr_load_dll:
        raise InjectionFailure("LdrLoadDll", 0, "没有拿到 ntdll!LdrLoadDll 的地址")
    path = ctx.dll_path.encode("utf-16-le") + b"\x00\x00"
    header = 16 if ctx.bits == 64 else 8
    handle_size = 8 if ctx.bits == 64 else 4
    stub_length = len(shellcode.ldr_load_stub(ctx.bits, ctx.ldr_load_dll, 0, 0))

    # 代码页会被改成「只读可执行」，LdrLoadDll 要把模块句柄写回数据区，
    # 所以数据和代码必须分开申请，不能共用一页（否则写句柄时访问违例）。
    data_size = header + len(path) + handle_size
    code_address = primitives.allocate(ctx.handle, stub_length, "启动时注入桩（代码）")
    code_allocation = Allocation(address=code_address, size=stub_length, purpose="启动时注入桩（代码）")
    ctx.txn.note_allocation(code_allocation)
    data_address = primitives.allocate(ctx.handle, data_size, "启动时注入桩（参数）")
    data_allocation = Allocation(address=data_address, size=data_size, purpose="启动时注入桩（参数）")
    ctx.txn.note_allocation(data_allocation)

    unicode_string = data_address
    handle_out = data_address + header + len(path)
    stub = shellcode.ldr_load_stub(ctx.bits, ctx.ldr_load_dll, unicode_string, handle_out)
    primitives.write(ctx.handle, code_address, stub)
    primitives.protect(ctx.handle, code_address, stub_length, primitives.PAGE_EXECUTE_READ)

    block = bytearray(data_size)
    struct.pack_into("<HH", block, 0, len(path) - 2, len(path))
    buffer_address = unicode_string + header
    if ctx.bits == 64:
        struct.pack_into("<Q", block, 8, buffer_address)
    else:
        struct.pack_into("<I", block, 4, buffer_address)
    block[header: header + len(path)] = path
    primitives.write(ctx.handle, data_address, bytes(block))
    return code_address, code_allocation


@register
class EarlyBird(Recipe):
    id = "R6"
    name = "Early Bird（挂起创建 → 主线程 APC → 恢复）"
    entry = "桩在目标内调用 ntdll!LdrLoadDll"
    transfer = "把桩作为 APC 投给主线程，入口点之前执行"
    timing = "启动时"
    traces = "无新线程；主线程在初始化阶段执行一次 APC；模块表新增一项"
    launch_only = True

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        if ctx.launch is None:
            return (False, "需要由本工具启动目标（launch --suspended）")
        if not getattr(ctx.launch, "tid", 0):
            return (False, "拿不到目标主线程的 ID")
        # 跨位数时 APC 要投给 32 位地址，在加载器初始化阶段的行为没有验证，按不支持处理
        if ctx.bits != host_bits():
            return (False, "R6 的 64 位工具 → 32 位目标组合没有验证，按不支持处理")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        address, _ = _build_payload(ctx)
        tid = int(getattr(ctx.launch, "tid", 0))
        primitives.queue_apc(tid, address, 0)
        ctx.report.mark(Level.L0, SKIPPED)
        ctx.txn.notes.append("Early Bird：桩已作为 APC 投递给主线程，恢复后由加载器执行")


@register
class LaunchAndInject(Recipe):
    id = "R7"
    name = "启动并注入（挂起创建 → LdrLoadDll 线程 → 恢复）"
    entry = "桩在目标内调用 ntdll!LdrLoadDll"
    transfer = "挂起状态下新建远程线程执行桩"
    timing = "启动时"
    traces = "新线程（起始地址在私有内存）；模块表新增一项；桩与参数缓冲（用后释放）"
    launch_only = True

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        if ctx.launch is None:
            return (False, "需要由本工具启动目标（launch --suspended）")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        address, allocation = _build_payload(ctx)
        thread = primitives.create_remote_thread(ctx.handle, address, None)
        ctx.txn.note_thread(thread.tid)
        try:
            thread = primitives.wait_thread(thread, ctx.timeout)
        finally:
            primitives.close_handle(thread.handle)
        if thread.status == "timeout":
            keep_allocation(ctx, allocation, "桩线程还在运行")
            raise InjectionFailure(
                "WaitForSingleObject", 0, f"启动时注入的线程 {thread.tid} 在 {ctx.timeout:g} 秒内没有结束"
            )
        ctx.report.exit_code = thread.exit_code
        status = int(thread.exit_code or 0)
        if status != 0:
            dos = int(api.RtlNtStatusToDosError.call(status).value or 0)
            raise InjectionFailure("LdrLoadDll", dos, f"LdrLoadDll 返回 NTSTATUS 0x{status & 0xFFFFFFFF:08X}")
        ctx.report.mark(Level.L0, PASSED)

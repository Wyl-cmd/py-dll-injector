"""配方共用的收尾逻辑：加载器类配方都要「写路径、建线程、等结果、看退出码」。"""

from __future__ import annotations

from .. import primitives
from ..primitives import Allocation, PrimitiveError, RemoteThread
from ..report import PASSED, SKIPPED, Level
from .base import InjectionFailure, RecipeContext


def remote_load_library(ctx: RecipeContext) -> int:
    """取目标里的 LoadLibraryW 地址。"""
    try:
        return primitives.remote_export(ctx.profile, "kernel32.dll", "LoadLibraryW")
    except PrimitiveError as exc:
        raise InjectionFailure(exc.api, exc.code, exc.detail) from exc


def await_loader_thread(ctx: RecipeContext, thread: RemoteThread, api_name: str = "CreateRemoteThread") -> None:
    """等线程结束并按 LoadLibrary 的语义判定 L0。"""
    if thread.status == "timeout":
        raise InjectionFailure(
            "WaitForSingleObject",
            0,
            f"{api_name} 建的线程 {thread.tid} 在 {ctx.timeout:g} 秒内没有结束："
            "DllMain 可能在做重活或卡在加载器锁上",
        )
    if thread.status != "ok" or thread.exit_code is None:
        raise InjectionFailure("GetExitCodeThread", 0, "拿不到远程线程的退出码")
    ctx.report.exit_code = thread.exit_code
    if thread.exit_code == 0:
        raise InjectionFailure("LoadLibraryW", 0, "LoadLibraryW 返回空", diagnose=True)
    ctx.report.mark(Level.L0, PASSED)


def run_loader_thread(ctx: RecipeContext, create, api_name: str = "CreateRemoteThread") -> None:
    """R1 / R2 / R3 的共同流程。``create(load_library, path_address)`` 负责建线程。"""
    load_library = remote_load_library(ctx)
    ctx.logger.debug("step", "取得目标侧 LoadLibraryW", address=load_library)

    data = ctx.dll_path_bytes()
    address = primitives.allocate(ctx.handle, len(data), "DLL 路径")
    allocation = Allocation(address=address, size=len(data), purpose="DLL 路径")
    ctx.txn.note_allocation(allocation)
    thread: RemoteThread | None = None
    try:
        primitives.write(ctx.handle, address, data)
        ctx.logger.debug("step", "写入 DLL 路径", bytes=len(data), address=address)
        thread = create(load_library, address)
    finally:
        if thread is None:
            primitives.free_quietly(ctx.handle, allocation, ctx.txn.notes)

    ctx.txn.note_thread(thread.tid)
    try:
        thread = primitives.wait_thread(thread, ctx.timeout)
    finally:
        primitives.free_quietly(ctx.handle, allocation, ctx.txn.notes)
        primitives.close_handle(thread.handle)
    await_loader_thread(ctx, thread, api_name)


def keep_allocation(ctx: RecipeContext, allocation: Allocation, reason: str) -> None:
    """这块内存可能还会被目标里的代码用到，不能释放：标记为已处理并记一条说明。"""
    allocation.released = True
    ctx.txn.notes.append(f"保留 0x{allocation.address:X}（{allocation.size} 字节）：{reason}")


def mark_l0_skipped(ctx: RecipeContext, reason: str) -> None:
    """没有「远程调用返回」这一步的配方（劫持、APC、钩子）用。"""
    ctx.report.mark(Level.L0, SKIPPED)
    ctx.txn.notes.append(f"L0 跳过：{reason}")

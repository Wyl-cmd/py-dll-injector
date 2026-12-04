"""失败归因：把「加载失败」变成目标侧的真实错误码与原因（项目方案 6.6 节）。

关键是**不能在注入器进程里猜错误码**：``GetLastError`` 是每线程的，加载失败发生在
目标的那个远程线程里。所以要么读线程退出码，要么再派一个诊断桩去问。
"""

from __future__ import annotations

from . import primitives, shellcode
from .primitives import PrimitiveError, Transaction
from .report import Failure
from .target import TargetProfile


def diagnose_load(
    profile: TargetProfile,
    handle: int,
    dll_path: str,
    timeout: float,
    txn: Transaction,
) -> tuple[int, str]:
    """在目标里执行诊断桩，问出 ``LoadLibraryW`` 的真实错误码。

    返回（目标侧错误码, 说明）。桩成功时返回 :data:`shellcode.DIAG_OK`，此时错误码为 0。
    """
    try:
        load_library = primitives.remote_export(profile, "kernel32.dll", "LoadLibraryW")
        get_last_error = primitives.remote_export(profile, "kernel32.dll", "GetLastError")
    except PrimitiveError as exc:
        return (0, f"取不到目标侧函数地址：{exc}")

    code = shellcode.diag_stub(profile.bits, load_library, get_last_error)
    parameter = dll_path.encode("utf-16-le") + b"\x00\x00"
    try:
        thread = primitives.write_and_run(handle, code, parameter, timeout, "诊断桩", txn)
    except PrimitiveError as exc:
        return (0, f"诊断桩执行失败：{exc}")

    if thread.status == "timeout":
        return (0, "诊断桩超时未结束")
    exit_code = thread.exit_code or 0
    if exit_code == shellcode.DIAG_OK:
        return (0, "诊断桩加载成功：首次失败可能是瞬时的，已按成功处理")
    if exit_code == 0:
        return (0, "目标侧 GetLastError 也是 0，无法进一步定位")
    return (exit_code, "目标侧报告的加载失败原因")


def explain_missing_module(dll_name: str, imports: list[str]) -> Failure:
    """模块没出现在列表里时的说明。"""
    detail = f"目标模块列表里没有 {dll_name}"
    if imports:
        detail += f"；该 DLL 依赖 {', '.join(imports[:6])}"
    return Failure.from_code("模块核对", 0, detail)

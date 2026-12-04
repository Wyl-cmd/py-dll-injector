"""失败归因：把「加载失败」变成目标侧的真实错误码与原因（项目方案 6.6 节）。

关键是**不能在注入器进程里猜错误码**：``GetLastError`` 是每线程的，加载失败发生在
目标的那个远程线程里。所以要么读线程退出码，要么再派一个诊断桩去问。
"""

from __future__ import annotations

from collections.abc import Iterable

from . import primitives, shellcode
from .primitives import PrimitiveError, Transaction
from .report import Failure
from .target import Module, TargetProfile, lossy_form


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


def explain_missing_module(
    dll_name: str,
    imports: list[str],
    exit_code: int | None = None,
    modules: Iterable[Module] = (),
) -> Failure:
    """加载函数没有报错，但模块没出现在目标里时的说明（项目方案 6.6 节：判失败，转崩溃归因）。

    把现场数据写进详情：线程退出码、目标当前的模块数、有没有同名模块。只说
    「模块列表里没有 x.dll」没法区分「线程根本没执行加载」「加载时抛了异常」
    「同名但是另一个文件」这三种情况。
    """
    detail = f"目标模块列表里没有 {dll_name}"
    if imports:
        detail += f"；该 DLL 依赖 {', '.join(imports[:6])}"
    evidence: list[str] = []
    if exit_code is not None:
        evidence.append(f"加载线程退出码 0x{exit_code:08X}")
    listed = list(modules)
    if listed:
        evidence.append(f"目标当前有 {len(listed)} 个模块")
    same_name = [module for module in listed if module.name.lower() == dll_name.lower()]
    same_base = [
        module
        for module in listed
        if exit_code is not None and (module.base & 0xFFFFFFFF) == exit_code
    ]
    action: str | None = None
    if same_base:
        evidence.append("退出码与这个模块的基址低位相符，但文件名不同：" + "、".join(m.path for m in same_base))
    lossy_base = [module for module in same_base if module.name.lower() == lossy_form(dll_name).lower()]
    if lossy_base:
        evidence.append("这个模块的名字按系统代码页转换后丢失了字符，没能取回真实路径")
    if same_name:
        evidence.append("目标里有同名模块，但路径不同：" + "、".join(m.path for m in same_name[:3]))
        cause = "目标里已经有一个同名模块，但与要注入的不是同一个文件；要注入的这份没有被加载"
    elif lossy_base:
        cause = "模块已经加载（退出码等于它的基址低位），但名字被系统代码页转换成了问号，且没能取回真实路径"
        action = "多半是没有权限读取目标进程：以管理员身份重启工具后再核对"
    elif exit_code is not None and exit_code >= 0xC0000000:
        cause = "远程线程以异常码结束：DLL 在加载期间抛了异常，或者取到的加载函数地址不对"
    else:
        cause = "加载函数返回了非空，模块却没有留在目标里：多半是远程线程没有真正完成加载（取到的函数地址不对）"
    if action is None:
        action = "用 -v 查看每次 API 调用；用 inspect 查看目标当前的模块列表；确认 DLL 与目标位数一致"
    if evidence:
        detail += "；" + "；".join(evidence)
    return Failure(api="模块核对", code=0, info=None, detail=detail, custom_cause=cause, custom_action=action)


#: 常见的进程退出码（崩溃归因用）
_EXIT_CODE_TEXT = {
    0xC0000005: "访问冲突 0xC0000005",
    0xC000001D: "非法指令 0xC000001D",
    0xC0000094: "整数除零 0xC0000094",
    0xC00000FD: "栈溢出 0xC00000FD",
    0xC0000409: "安全机制终止进程（栈缓冲区溢出等）0xC0000409",
    0xC0000374: "堆损坏 0xC0000374",
    0xC0000135: "找不到依赖的 DLL 0xC0000135",
    0xC0000142: "DLL 初始化失败 0xC0000142",
}


def describe_exit(code: int | None) -> str:
    """把进程退出码翻译成一句可读的话。"""
    if code is None:
        return "退出码未知"
    if code in _EXIT_CODE_TEXT:
        return _EXIT_CODE_TEXT[code]
    if code == 0:
        return "退出码 0（正常结束）"
    if code >= 0xC0000000:
        return f"异常退出码 0x{code:08X}"
    return f"退出码 {code}（0x{code:08X}）"

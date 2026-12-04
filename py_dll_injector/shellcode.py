"""目标内执行的小段机器码。

只使用公开的 x64 / x86 指令编码，不内联任何二进制 blob；指令序列在测试里会用 capstone
反汇编比对（阶段 2 起）。

设计要求（来自验证结论）：

- 结尾用 ``ret``，**不用伪造返回地址的写法**，避免在启用影子栈的进程上触发控制保护。
- 冻结寄存器用 ``rdi`` 而不是 ``rbp``：不需要恢复栈帧，减少出错面。
- 失败时调用目标侧的 ``GetLastError``，把真实错误码带回来当线程退出码。
"""

from __future__ import annotations

import struct


class ShellcodeError(ValueError):
    """无法为这种组合生成桩代码。"""


#: 诊断桩成功时的哨兵值。必须区别于 Win32 错误码（<= 0x4FFF 一带）与 NTSTATUS（>= 0xC0000000），
#: 否则无法判断线程退出码到底是「成功」还是「失败」——模块句柄低 32 位什么值都可能是。
DIAG_OK = 0x00BEEF00


def diag_stub(bits: int, load_library_w: int, get_last_error: int) -> bytes:
    """生成诊断桩：调用 ``LoadLibraryW(path)``。

    成功返回 :data:`DIAG_OK`，失败返回**目标线程里**的 ``GetLastError``。
    不能直接返回模块句柄：线程退出码只有 32 位，句柄低位可能带最高位，
    与 NTSTATUS 无法区分（实测踩过这个坑）。
    """
    if bits == 64:
        return _diag_stub_x64(load_library_w, get_last_error)
    if bits == 32:
        return _diag_stub_x86(load_library_w, get_last_error)
    raise ShellcodeError(f"不支持的位数: {bits}")


def _diag_stub_x64(load_library_w: int, get_last_error: int) -> bytes:
    code = bytearray()
    code += b"\x48\x83\xEC\x28"                                     # sub rsp, 0x28（影空间 + 对齐）
    code += b"\x48\x89\xCF"                                         # mov rdi, rcx（保存 path）
    code += b"\x48\xB8" + struct.pack("<Q", load_library_w)         # mov rax, LoadLibraryW
    code += b"\x48\x89\xF9"                                         # mov rcx, rdi
    code += b"\xFF\xD0"                                             # call rax
    code += b"\x48\x85\xC0"                                         # test rax, rax
    code += b"\x74\x07"                                             # jz 失败分支（+7）
    code += b"\xB8" + struct.pack("<I", DIAG_OK)                    # mov eax, DIAG_OK
    code += b"\xEB\x0C"                                             # jmp 到收尾（+12）
    code += b"\x48\xB8" + struct.pack("<Q", get_last_error)         # mov rax, GetLastError
    code += b"\xFF\xD0"                                             # call rax
    code += b"\x48\x83\xC4\x28"                                     # add rsp, 0x28
    code += b"\xC3"                                                 # ret
    return bytes(code)


def _diag_stub_x86(load_library_w: int, get_last_error: int) -> bytes:
    code = bytearray()
    code += b"\x8B\x44\x24\x04"                                     # mov eax, [esp+4]（线程参数）
    code += b"\x50"                                                 # push eax
    code += b"\xB8" + struct.pack("<I", load_library_w)             # mov eax, LoadLibraryW
    code += b"\xFF\xD0"                                             # call eax（stdcall，被调方清栈）
    code += b"\x85\xC0"                                             # test eax, eax
    code += b"\x74\x07"                                             # jz 失败分支（+7）
    code += b"\xB8" + struct.pack("<I", DIAG_OK)                    # mov eax, DIAG_OK
    code += b"\xEB\x07"                                             # jmp 到 ret（+7）
    code += b"\xB8" + struct.pack("<I", get_last_error)             # mov eax, GetLastError
    code += b"\xFF\xD0"                                             # call eax
    code += b"\xC3"                                                 # ret
    return bytes(code)


def call_export_stub(bits: int, function: int, thunk: int) -> bytes:
    """生成一跳桩：把线程参数原样转给目标函数。

    线程起始例程的返回值会成为线程退出码，因此可以直接用 ``CreateRemoteThread`` 调用
    只有一个 32 位参数、返回 32 位整数的导出（例如 ``PyInjector_Ping``）。
    """
    del thunk  # 保留参数位，阶段 2 支持多参数时会用到
    if bits == 64:
        code = b"\x48\xB8" + struct.pack("<Q", function) + b"\xFF\xE0"    # mov rax, f ; jmp rax
        return code
    if bits == 32:
        return b"\xB8" + struct.pack("<I", function) + b"\xFF\xE0"        # mov eax, f ; jmp eax
    raise ShellcodeError(f"不支持的位数: {bits}")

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


def ldr_load_stub(bits: int, ldr_load_dll: int, unicode_string: int, handle_out: int) -> bytes:
    """调用 ``ntdll!LdrLoadDll`` 的桩（R6 / R7）。

    挂起创建的进程里 kernel32 还没映射进来，只能用 ntdll 自己的加载器入口。
    参数：``LdrLoadDll(NULL, 0, &UNICODE_STRING, &HANDLE)``；返回值是 NTSTATUS（0 为成功）。
    """
    if bits == 64:
        code = bytearray()
        code += b"\x48\x83\xEC\x28"                                   # sub rsp, 0x28
        code += b"\x31\xC9"                                           # xor ecx, ecx（PathToFile = NULL）
        code += b"\x31\xD2"                                           # xor edx, edx（Flags = 0）
        code += b"\x49\xB8" + struct.pack("<Q", unicode_string)       # mov r8, &UNICODE_STRING
        code += b"\x49\xB9" + struct.pack("<Q", handle_out)           # mov r9, &HANDLE
        code += b"\x48\xB8" + struct.pack("<Q", ldr_load_dll)         # mov rax, LdrLoadDll
        code += b"\xFF\xD0"                                           # call rax
        code += b"\x48\x83\xC4\x28"                                   # add rsp, 0x28
        code += b"\xC3"                                               # ret
        return bytes(code)
    if bits == 32:
        code = bytearray()
        code += b"\x68" + struct.pack("<I", handle_out)               # push &HANDLE
        code += b"\x68" + struct.pack("<I", unicode_string)           # push &UNICODE_STRING
        code += b"\x6A\x00"                                           # push 0（Flags）
        code += b"\x6A\x00"                                           # push 0（PathToFile）
        code += b"\xB8" + struct.pack("<I", ldr_load_dll)             # mov eax, LdrLoadDll
        code += b"\xFF\xD0"                                           # call eax（stdcall）
        code += b"\xC3"                                               # ret
        return bytes(code)
    raise ShellcodeError(f"不支持的位数: {bits}")


def hijack_stub(bits: int, load_library_w: int, path_address: int, return_ip: int) -> bytes:
    """线程劫持用的桩（R4）：调用 ``LoadLibraryW`` 后回到被劫持线程原来的位置。

    只动 rax / rcx（x86 上还有 eax / ecx），并原样恢复；跳回时用 r11（易失寄存器）。
    """
    if bits == 64:
        code = bytearray()
        code += b"\x50"                                               # push rax
        code += b"\x51"                                               # push rcx
        code += b"\x48\x83\xEC\x28"                                   # sub rsp, 0x28
        code += b"\x48\xB9" + struct.pack("<Q", path_address)         # mov rcx, path
        code += b"\x48\xB8" + struct.pack("<Q", load_library_w)       # mov rax, LoadLibraryW
        code += b"\xFF\xD0"                                           # call rax
        code += b"\x48\x83\xC4\x28"                                   # add rsp, 0x28
        code += b"\x59"                                               # pop rcx
        code += b"\x58"                                               # pop rax
        code += b"\x49\xBB" + struct.pack("<Q", return_ip)            # mov r11, 原 RIP
        code += b"\x41\xFF\xE3"                                       # jmp r11
        return bytes(code)
    if bits == 32:
        code = bytearray()
        code += b"\x50"                                               # push eax
        code += b"\x51"                                               # push ecx
        code += b"\x68" + struct.pack("<I", path_address)             # push path
        code += b"\xB8" + struct.pack("<I", load_library_w)           # mov eax, LoadLibraryW
        code += b"\xFF\xD0"                                           # call eax（stdcall）
        code += b"\x59"                                               # pop ecx
        code += b"\x58"                                               # pop eax
        code += b"\x68" + struct.pack("<I", return_ip)                # push 原 EIP
        code += b"\xC3"                                               # ret
        return bytes(code)
    raise ShellcodeError(f"不支持的位数: {bits}")


def loader_stub(bits: int, load_library_ex_w: int, get_last_error: int, flags: int = 0x00000008) -> bytes:
    """R9 的加载桩：用 ``LoadLibraryExW(path, NULL, flags)`` 加载，默认是 ALTERED_SEARCH_PATH。

    成功返回 :data:`DIAG_OK`，失败返回目标线程里的 ``GetLastError``。
    桩本身在私有内存里执行，模块表上的痕迹与 R1 不同（线程起始地址不在 kernel32）。
    """
    if bits == 64:
        code = bytearray()
        code += b"\x48\x83\xEC\x28"                                   # sub rsp, 0x28
        code += b"\x48\x89\xCF"                                       # mov rdi, rcx（path）
        code += b"\x48\xB8" + struct.pack("<Q", load_library_ex_w)    # mov rax, LoadLibraryExW
        code += b"\x48\x89\xF9"                                       # mov rcx, rdi
        code += b"\x31\xD2"                                           # xor edx, edx（hFile = NULL）
        code += b"\x41\xB8" + struct.pack("<I", flags)                # mov r8d, flags
        code += b"\xFF\xD0"                                           # call rax
        code += b"\x48\x85\xC0"                                       # test rax, rax
        code += b"\x74\x07"                                           # jz 失败分支（+7）
        code += b"\xB8" + struct.pack("<I", DIAG_OK)                  # mov eax, DIAG_OK
        code += b"\xEB\x0C"                                           # jmp 收尾（+12）
        code += b"\x48\xB8" + struct.pack("<Q", get_last_error)       # mov rax, GetLastError
        code += b"\xFF\xD0"                                           # call rax
        code += b"\x48\x83\xC4\x28"                                   # add rsp, 0x28
        code += b"\xC3"                                               # ret
        return bytes(code)
    if bits == 32:
        code = bytearray()
        code += b"\x8B\x44\x24\x04"                                   # mov eax, [esp+4]（path）
        code += b"\x68" + struct.pack("<I", flags)                    # push flags（stdcall 从右往左）
        code += b"\x6A\x00"                                           # push 0（hFile）
        code += b"\x50"                                               # push path
        code += b"\xB8" + struct.pack("<I", load_library_ex_w)        # mov eax, LoadLibraryExW
        code += b"\xFF\xD0"                                           # call eax（stdcall）
        code += b"\x85\xC0"                                           # test eax, eax
        code += b"\x74\x07"                                           # jz 失败分支（+7）
        code += b"\xB8" + struct.pack("<I", DIAG_OK)                  # mov eax, DIAG_OK
        code += b"\xEB\x07"                                           # jmp 到 ret（+7）
        code += b"\xB8" + struct.pack("<I", get_last_error)           # mov eax, GetLastError
        code += b"\xFF\xD0"                                           # call eax
        code += b"\xC3"                                               # ret
        return bytes(code)
    raise ShellcodeError(f"不支持的位数: {bits}")


def call_stub(
    bits: int,
    function: int,
    arg_count: int,
    data_address: int,
    out_address: int,
    cdecl: bool = True,
) -> bytes:
    """远程调用的桩：从数据块取参数，调用目标函数，把返回值写回数据块。

    线程退出码只有 32 位，不够装指针宽度的返回值，所以用 ``out_address`` 带回完整值，
    线程返回 0。x64 固定读 4 个参数（数据块里多出来的位置填 0）；x86 按从右往左压栈，
    ``cdecl`` 为真时由调用方（桩）清栈，为假时按 stdcall 交给被调方清。
    """
    if arg_count > (4 if bits == 64 else 16):
        raise ShellcodeError(f"{bits} 位下最多传 {4 if bits == 64 else 16} 个参数")
    word = 8 if bits == 64 else 4
    if bits == 64:
        code = bytearray()
        code += b"\x48\x83\xEC\x28"                                   # sub rsp, 0x28
        code += b"\x49\xBA" + struct.pack("<Q", data_address)         # mov r10, data
        code += b"\x49\x8B\x0A"                                       # mov rcx, [r10]
        code += b"\x49\x8B\x52\x08"                                   # mov rdx, [r10+8]
        code += b"\x4D\x8B\x42\x10"                                   # mov r8, [r10+16]
        code += b"\x4D\x8B\x4A\x18"                                   # mov r9, [r10+24]
        code += b"\x48\xB8" + struct.pack("<Q", function)             # mov rax, f
        code += b"\xFF\xD0"                                           # call rax
        code += b"\x49\xBA" + struct.pack("<Q", out_address)          # mov r10, out
        code += b"\x49\x89\x02"                                       # mov [r10], rax
        code += b"\x31\xC0"                                           # xor eax, eax
        code += b"\x48\x83\xC4\x28"                                   # add rsp, 0x28
        code += b"\xC3"                                               # ret
        return bytes(code)
    if bits == 32:
        code = bytearray()
        for index in reversed(range(arg_count)):
            code += b"\xFF\x35" + struct.pack("<I", data_address + index * word)  # push dword [data+4i]
        code += b"\xB8" + struct.pack("<I", function)                 # mov eax, f
        code += b"\xFF\xD0"                                           # call eax
        if cdecl and arg_count:
            code += b"\x83\xC4" + struct.pack("<B", arg_count * word) # add esp, 4*n
        code += b"\xA3" + struct.pack("<I", out_address)              # mov [out], eax
        code += b"\x31\xC0"                                           # xor eax, eax
        code += b"\xC3"                                               # ret
        return bytes(code)
    raise ShellcodeError(f"不支持的位数: {bits}")

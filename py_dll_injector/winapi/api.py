"""项目用到的 Windows API 声明。

只声明已经确定类型的接口；新阶段要用新接口时在这里追加，不要在别处临时 ``WinDLL``。
每个声明的模块候选顺序按「最常见在前、转发目标在后」排列。
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes as wt

from ._bind import PVOID, SIZE_T, define
from ._structs import MODULEENTRY32W, SYSTEM_INFO

# ---------------------------------------------------------------- 进程与句柄

OpenProcess = define("OpenProcess", wt.HANDLE, [wt.DWORD, wt.BOOL, wt.DWORD], kind="handle")
CloseHandle = define("CloseHandle", wt.BOOL, [wt.HANDLE])
GetCurrentProcess = define("GetCurrentProcess", wt.HANDLE, [], kind="always")
GetCurrentProcessId = define("GetCurrentProcessId", wt.DWORD, [], kind="always")
ProcessIdToSessionId = define("ProcessIdToSessionId", wt.BOOL, [wt.DWORD, ctypes.POINTER(wt.DWORD)])
QueryFullProcessImageNameW = define(
    "QueryFullProcessImageNameW", wt.BOOL, [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
)
IsWow64Process2 = define(
    "IsWow64Process2", wt.BOOL, [wt.HANDLE, ctypes.POINTER(wt.WORD), ctypes.POINTER(wt.WORD)]
)
GetNativeSystemInfo = define(
    "GetNativeSystemInfo", None, [ctypes.POINTER(SYSTEM_INFO)], modules=("kernel32",), kind="always"
)

# ---------------------------------------------------------------- 远程内存

VirtualAllocEx = define("VirtualAllocEx", PVOID, [wt.HANDLE, PVOID, SIZE_T, wt.DWORD, wt.DWORD])
VirtualFreeEx = define("VirtualFreeEx", wt.BOOL, [wt.HANDLE, PVOID, SIZE_T, wt.DWORD])
VirtualProtectEx = define(
    "VirtualProtectEx", wt.BOOL, [wt.HANDLE, PVOID, SIZE_T, wt.DWORD, ctypes.POINTER(wt.DWORD)]
)
WriteProcessMemory = define(
    "WriteProcessMemory", wt.BOOL, [wt.HANDLE, PVOID, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)]
)
VirtualQueryEx = define(
    "VirtualQueryEx", ctypes.c_size_t, [wt.HANDLE, PVOID, PVOID, ctypes.c_size_t],
    modules=("kernel32", "kernelbase"), kind="always",
)
ReadProcessMemory = define(
    "ReadProcessMemory", wt.BOOL, [wt.HANDLE, PVOID, PVOID, SIZE_T, ctypes.POINTER(SIZE_T)]
)

# ---------------------------------------------------------------- 远程线程

#: lpStartAddress 声明为 PVOID 而不是 WINFUNCTYPE：调用方传入的是目标进程里的地址（int），
#: 声明成函数指针类型会触发 ctypes 的类型转换，用 void* 更贴近实际语义。
CreateRemoteThread = define(
    "CreateRemoteThread",
    wt.HANDLE,
    [wt.HANDLE, PVOID, SIZE_T, PVOID, PVOID, wt.DWORD, ctypes.POINTER(wt.DWORD)],
    kind="handle",
)
WaitForSingleObject = define("WaitForSingleObject", wt.DWORD, [wt.HANDLE, wt.DWORD], kind="always")
GetExitCodeThread = define("GetExitCodeThread", wt.BOOL, [wt.HANDLE, ctypes.POINTER(wt.DWORD)])

# ---------------------------------------------------------------- 线程操作（阶段 3）

OpenThread = define("OpenThread", wt.HANDLE, [wt.DWORD, wt.BOOL, wt.DWORD], kind="handle")
SuspendThread = define("SuspendThread", wt.DWORD, [wt.HANDLE], kind="dword")
ResumeThread = define("ResumeThread", wt.DWORD, [wt.HANDLE], kind="dword")
GetThreadContext = define("GetThreadContext", wt.BOOL, [wt.HANDLE, PVOID])
SetThreadContext = define("SetThreadContext", wt.BOOL, [wt.HANDLE, PVOID])
#: 跨位数（64 位工具操作 32 位目标里的线程）时必须用 Wow64 系列的上下文接口
Wow64GetThreadContext = define(
    "Wow64GetThreadContext", wt.BOOL, [wt.HANDLE, PVOID], modules=("kernel32", "kernelbase")
)
Wow64SetThreadContext = define(
    "Wow64SetThreadContext", wt.BOOL, [wt.HANDLE, PVOID], modules=("kernel32", "kernelbase")
)
Wow64SuspendThread = define(
    "Wow64SuspendThread", wt.DWORD, [wt.HANDLE], modules=("kernel32", "kernelbase"), kind="dword"
)
#: APC 投递：pfnAPC 是目标进程里的地址，dwData 是原样传给它的参数
QueueUserAPC = define(
    "QueueUserAPC", wt.DWORD, [PVOID, wt.HANDLE, SIZE_T], modules=("kernel32", "kernelbase"), kind="dword"
)
GetThreadId = define("GetThreadId", wt.DWORD, [wt.HANDLE], modules=("kernel32", "kernelbase"), kind="dword")
#: R8：找出目标里带消息循环的窗口线程，并给它发一条空消息触发钩子
EnumWindows = define("EnumWindows", wt.BOOL, [PVOID, SIZE_T], modules=("user32",))
GetWindowThreadProcessId = define(
    "GetWindowThreadProcessId", wt.DWORD, [wt.HWND, ctypes.POINTER(wt.DWORD)], modules=("user32",)
)
PostThreadMessageW = define(
    "PostThreadMessageW", wt.BOOL, [wt.DWORD, wt.UINT, wt.WPARAM, wt.LPARAM], modules=("user32",)
)
SetWindowsHookExW = define(
    "SetWindowsHookExW", wt.HANDLE, [ctypes.c_int, PVOID, wt.HMODULE, wt.DWORD], modules=("user32",), kind="handle"
)
UnhookWindowsHookEx = define("UnhookWindowsHookEx", wt.BOOL, [wt.HANDLE], modules=("user32",))
LoadLibraryExW = define("LoadLibraryExW", wt.HMODULE, [wt.LPCWSTR, wt.HANDLE, wt.DWORD], kind="handle")

# ---------------------------------------------------------------- 模块枚举

CreateToolhelp32Snapshot = define(
    "CreateToolhelp32Snapshot", wt.HANDLE, [wt.DWORD, wt.DWORD], kind="handle"
)
Module32FirstW = define("Module32FirstW", wt.BOOL, [wt.HANDLE, ctypes.POINTER(MODULEENTRY32W)])
Module32NextW = define("Module32NextW", wt.BOOL, [wt.HANDLE, ctypes.POINTER(MODULEENTRY32W)])
#: 线程枚举（R4、R5 需要先在目标里找到可挂起 / 可警醒的线程）
Thread32First = define("Thread32First", wt.BOOL, [wt.HANDLE, PVOID])
Thread32Next = define("Thread32Next", wt.BOOL, [wt.HANDLE, PVOID])
# Toolhelp32 的模块名会丢掉系统代码页表示不了的字符，用它按基址向目标加载器取真实路径。
# 返回长度，0 表示失败（不是 0xFFFFFFFF），所以调用方要看返回值本身
K32GetModuleFileNameExW = define(
    "K32GetModuleFileNameExW", wt.DWORD, [wt.HANDLE, wt.HMODULE, wt.LPWSTR, wt.DWORD], kind="dword"
)

# ---------------------------------------------------------------- 本地加载器

GetModuleHandleW = define("GetModuleHandleW", wt.HMODULE, [wt.LPCWSTR], kind="handle")
GetProcAddress = define("GetProcAddress", PVOID, [wt.HMODULE, wt.LPCSTR])
LoadLibraryW = define("LoadLibraryW", wt.HMODULE, [wt.LPCWSTR], kind="handle")
FreeLibrary = define("FreeLibrary", wt.BOOL, [wt.HMODULE])
# ---------------------------------------------------------------- 日志通道（阶段 4）

CreateNamedPipeW = define(
    "CreateNamedPipeW",
    wt.HANDLE,
    [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, PVOID],
    kind="handle",
)
ConnectNamedPipe = define("ConnectNamedPipe", wt.BOOL, [wt.HANDLE, PVOID])
DisconnectNamedPipe = define("DisconnectNamedPipe", wt.BOOL, [wt.HANDLE])
ReadFile = define(
    "ReadFile", wt.BOOL, [wt.HANDLE, PVOID, wt.DWORD, ctypes.POINTER(wt.DWORD), PVOID]
)
CreateFileW = define(
    "CreateFileW",
    wt.HANDLE,
    [wt.LPCWSTR, wt.DWORD, wt.DWORD, PVOID, wt.DWORD, wt.DWORD, wt.HANDLE],
    kind="handle",
)
WriteFile = define(
    "WriteFile", wt.BOOL, [wt.HANDLE, PVOID, wt.DWORD, ctypes.POINTER(wt.DWORD), PVOID]
)
GetExitCodeProcess = define(
    "GetExitCodeProcess", wt.BOOL, [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
)
GetLastError = define("GetLastError", wt.DWORD, [], modules=("kernel32", "kernelbase"), kind="always")

# ---------------------------------------------------------------- 缓解策略与令牌

#: PROCESS_MITIGATION_POLICY 的取值见 SDK winnt.h。枚举里 ProcessMitigationOptionsMask 占一位，
#: 漏掉会让 6 之后的编号整体偏一：ProcessSignaturePolicy 是 8，ProcessControlFlowGuardPolicy 是 7。
GetProcessMitigationPolicy = define(
    "GetProcessMitigationPolicy", wt.BOOL, [wt.HANDLE, ctypes.c_int, PVOID, SIZE_T]
)
OpenProcessToken = define(
    "OpenProcessToken",
    wt.BOOL,
    [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)],
    modules=("advapi32", "kernelbase"),
)
GetTokenInformation = define(
    "GetTokenInformation",
    wt.BOOL,
    [wt.HANDLE, ctypes.c_int, PVOID, wt.DWORD, ctypes.POINTER(wt.DWORD)],
    modules=("advapi32", "kernelbase"),
)

# ---------------------------------------------------------------- ntdll

NtQueryInformationProcess = define(
    "NtQueryInformationProcess",
    ctypes.c_long,
    [wt.HANDLE, wt.ULONG, PVOID, wt.ULONG, ctypes.POINTER(wt.ULONG)],
    modules=("ntdll",),
    kind="ntstatus",
)
#: R2：不经过 kernel32 的线程创建。参数表见 NTAPI 文档，最后一项 AttributeList 传空。
NtCreateThreadEx = define(
    "NtCreateThreadEx",
    ctypes.c_long,
    [PVOID, wt.DWORD, PVOID, wt.HANDLE, PVOID, PVOID, wt.ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID],
    modules=("ntdll",),
    kind="ntstatus",
)
#: R3：另一个原生线程创建接口，兼容性备选
RtlCreateUserThread = define(
    "RtlCreateUserThread",
    ctypes.c_long,
    [wt.HANDLE, PVOID, wt.BOOL, wt.ULONG, PVOID, PVOID, PVOID, PVOID, PVOID, PVOID],
    modules=("ntdll",),
    kind="ntstatus",
)
#: 阶段 5：手动映射时把映像登记到 x64 的异常表
RtlAddFunctionTable = define(
    "RtlAddFunctionTable", wt.BOOL, [PVOID, wt.DWORD, ctypes.c_uint64], modules=("ntdll", "kernelbase")
)
RtlDeleteFunctionTable = define(
    "RtlDeleteFunctionTable", wt.BOOL, [PVOID], modules=("ntdll", "kernelbase")
)
RtlNtStatusToDosError = define(
    "RtlNtStatusToDosError", wt.ULONG, [ctypes.c_long], modules=("ntdll", "kernel32"), kind="always"
)

# ---------------------------------------------------------------- 其它（后续阶段）

#: 阶段 5 手动映射要用：把映像登记为合法的 CFG 调用目标。实测只在 KernelBase 导出。
SetProcessValidCallTargets = define(
    "SetProcessValidCallTargets",
    wt.BOOL,
    [wt.HANDLE, PVOID, SIZE_T, wt.ULONG, PVOID],
    modules=("kernelbase", "kernel32"),
)
#: 阶段 0 的自检用
IsUserAnAdmin = define("IsUserAnAdmin", wt.BOOL, [], modules=("shell32",))

# ---------------------------------------------------------------- 启动目标（阶段 2）

CreateProcessW = define(
    "CreateProcessW",
    wt.BOOL,
    [wt.LPCWSTR, wt.LPWSTR, PVOID, PVOID, wt.BOOL, wt.DWORD, PVOID, wt.LPCWSTR, PVOID, PVOID],
)
InitializeProcThreadAttributeList = define(
    "InitializeProcThreadAttributeList", wt.BOOL, [PVOID, wt.DWORD, wt.DWORD, ctypes.POINTER(SIZE_T)]
)
UpdateProcThreadAttribute = define(
    "UpdateProcThreadAttribute",
    wt.BOOL,
    [PVOID, wt.DWORD, SIZE_T, PVOID, SIZE_T, PVOID, ctypes.POINTER(SIZE_T)],
)
DeleteProcThreadAttributeList = define(
    "DeleteProcThreadAttributeList", None, [PVOID], kind="always"
)
ResumeThread = define("ResumeThread", wt.DWORD, [wt.HANDLE], kind="dword")
TerminateProcess = define("TerminateProcess", wt.BOOL, [wt.HANDLE, wt.UINT])

# ---------------------------------------------------------------- 完整性级别（阶段 1）

GetSidSubAuthorityCount = define(
    "GetSidSubAuthorityCount",
    ctypes.POINTER(ctypes.c_ubyte),
    [PVOID],
    modules=("advapi32", "kernelbase"),
    kind="pointer",
)
GetSidSubAuthority = define(
    "GetSidSubAuthority",
    ctypes.POINTER(wt.DWORD),
    [PVOID, wt.DWORD],
    modules=("advapi32", "kernelbase"),
    kind="pointer",
)

# ---------------------------------------------------------------- 签名验证（阶段 1）

WinVerifyTrust = define(
    "WinVerifyTrust", ctypes.c_long, [wt.HWND, PVOID, PVOID], modules=("wintrust",)
)

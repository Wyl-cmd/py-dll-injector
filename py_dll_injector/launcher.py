"""启动目标进程（P9）：挂起创建、施加缓解策略。

为什么需要它：签名策略（仅允许微软签名镜像）**只能在创建进程时设置**，进程起来之后
自己调用 `SetProcessMitigationPolicy` 会失败。靶场要靠这里造出带策略的目标，
`launch` 命令和阶段 2 的端到端测试都基于它。
"""

from __future__ import annotations

import ctypes
import time
from dataclasses import dataclass

from .primitives import SIZE_T, PrimitiveError
from .winapi import PROCESS_INFORMATION, STARTUPINFOEXW, api

CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
EXTENDED_STARTUPINFO_PRESENT = 0x00080000

PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = 0x00020007

#: 创建进程时施加的缓解策略。位位置取自 SDK winbase.h 的
#: PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON；注意这些位从第 32 位起算。
MITIGATIONS = {
    "extension_point": 1 << 32,   # 禁用扩展点（AppInit_DLLs 一类）
    "acg": 1 << 36,               # 禁止动态代码
    "cfg": 1 << 40,               # 控制流防护
    "signature": 1 << 44,         # 仅允许微软签名镜像
    "font_disable": 1 << 48,
    "image_load_no_remote": 1 << 52,
    "image_load_no_low_label": 1 << 56,
    "image_load_prefer_system32": 1 << 60,
}

MITIGATION_TITLES = {
    "extension_point": "禁用扩展点",
    "acg": "禁止动态代码",
    "cfg": "控制流防护",
    "signature": "仅允许微软签名镜像",
    "font_disable": "禁用非系统字体",
    "image_load_no_remote": "禁止远程映像",
    "image_load_no_low_label": "禁止低完整性映像",
    "image_load_prefer_system32": "优先 System32",
}


class LaunchError(RuntimeError):
    """启动失败。"""


@dataclass
class Launched:
    """启动结果。"""

    pid: int
    process: int              # 进程句柄
    thread: int | None        # 主线程句柄（挂起时保留，供恢复）
    suspended: bool = False
    mitigations: tuple[str, ...] = ()
    command_line: str = ""
    #: 主线程 ID（R6 的 Early Bird 要往它投 APC；关闭句柄后仍可用）
    tid: int = 0

    def resume(self) -> bool:
        if not self.suspended or not self.thread:
            return True
        result = api.ResumeThread.call(self.thread)
        if result.ok:
            self.suspended = False
        return bool(result.ok)

    def close(self) -> None:
        if self.thread:
            api.CloseHandle.call(self.thread)
            self.thread = None
        if self.process:
            api.CloseHandle.call(self.process)
            self.process = 0

    def terminate(self, exit_code: int = 0) -> None:
        if self.process:
            api.TerminateProcess.call(self.process, exit_code)


def mitigation_mask(names: list[str] | tuple[str, ...]) -> int:
    """把名字列表合成一个位掩码；遇到未知名字抛错。"""
    mask = 0
    for name in names:
        key = name.strip().lower()
        if not key:
            continue
        if key not in MITIGATIONS:
            raise LaunchError(f"未知的缓解策略：{name}（可用：{', '.join(MITIGATIONS)}）")
        mask |= MITIGATIONS[key]
    return mask


def wait_ready(pid: int, timeout: float = 5.0) -> bool:
    """等目标的加载器就绪（kernel32 已在模块链上）。

    刚 ``CreateProcessW`` 出来的进程头几毫秒枚举不到模块，之后还可能枚举到不完整的列表；
    这段时间里注入拿不到 ``LoadLibraryW`` 的地址，会误判成「目标里没有 kernel32」。
    """
    from . import target

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if target.loader_ready(target.modules_of(pid)):
                return True
        except target.TargetError:
            pass
        time.sleep(0.01)
    return False


def launch(
    exe: str,
    args: str = "",
    *,
    suspended: bool = False,
    mitigations: list[str] | tuple[str, ...] = (),
    no_window: bool = True,
) -> Launched:
    """启动一个进程；``suspended`` 为真时主线程保持挂起，等调用方 ``resume``。"""
    command_line = f'"{exe}" {args}'.strip()
    mask = mitigation_mask(mitigations)

    startup = STARTUPINFOEXW()
    startup.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
    information = PROCESS_INFORMATION()
    attribute_buffer = None

    if mask:
        needed = SIZE_T(0)
        api.InitializeProcThreadAttributeList.call(None, 1, 0, ctypes.byref(needed))
        if not needed.value:
            raise LaunchError(f"无法获取属性列表大小（错误码 {ctypes.get_last_error()}）")
        attribute_buffer = ctypes.create_string_buffer(int(needed.value))
        attribute_list = ctypes.cast(attribute_buffer, ctypes.c_void_p)
        if not api.InitializeProcThreadAttributeList.call(
            attribute_list, 1, 0, ctypes.byref(needed)
        ).ok:
            raise LaunchError("初始化属性列表失败")
        value = ctypes.c_uint64(mask)
        if not api.UpdateProcThreadAttribute.call(
            attribute_list,
            0,
            ctypes.c_size_t(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY),
            ctypes.byref(value),
            ctypes.sizeof(value),
            None,
            None,
        ).ok:
            raise LaunchError("设置缓解策略失败")
        startup.lpAttributeList = attribute_list

    flags = EXTENDED_STARTUPINFO_PRESENT
    if suspended:
        flags |= CREATE_SUSPENDED
    if no_window:
        flags |= CREATE_NO_WINDOW

    buffer = ctypes.create_unicode_buffer(command_line)
    try:
        result = api.CreateProcessW.call(
            None,
            buffer,
            None,
            None,
            False,
            flags,
            None,
            None,
            ctypes.byref(startup),
            ctypes.byref(information),
        )
    finally:
        if attribute_buffer is not None:
            api.DeleteProcThreadAttributeList.call(ctypes.cast(attribute_buffer, ctypes.c_void_p))

    if not result.ok:
        raise PrimitiveError("CreateProcessW", result.error, f"启动 {exe} 失败")

    tid_result = api.GetThreadId.call(information.hThread)
    launched = Launched(
        pid=int(information.dwProcessId),
        process=int(information.hProcess),
        thread=int(information.hThread),
        suspended=suspended,
        mitigations=tuple(mitigations),
        command_line=command_line,
        tid=int(tid_result.value) if tid_result.ok else 0,
    )
    if not suspended:
        # 等加载器就绪，避免调用方立刻注入时撞上「模块列表为空」的窗口
        wait_ready(launched.pid)
    return launched

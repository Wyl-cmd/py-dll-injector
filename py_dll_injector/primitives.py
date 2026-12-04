"""原语：注入的积木。

每个原语只做一件事，失败时抛 ``PrimitiveError``（带 API 名与错误码），由流水线转成报告。
``Transaction`` 负责记录本次注入在目标里留下的东西，结束时统一清理。
"""

from __future__ import annotations

import ctypes
import time
from collections.abc import Iterable
from ctypes import wintypes as wt
from dataclasses import dataclass, field

import psutil

from . import pe, target
from .target import Module, TargetProfile
from .winapi import api

SIZE_T = ctypes.c_size_t

#: 访问权限
ACCESS_CREATE_THREAD = 0x0002
ACCESS_VM_OPERATION = 0x0008
ACCESS_VM_READ = 0x0010
ACCESS_VM_WRITE = 0x0020
ACCESS_QUERY_INFORMATION = 0x0400
ACCESS_QUERY_LIMITED = 0x1000

#: R1 这类「写路径 + 建线程」真正需要的权限，不含 VM_READ
ACCESS_INJECT = ACCESS_CREATE_THREAD | ACCESS_VM_OPERATION | ACCESS_VM_WRITE | ACCESS_QUERY_LIMITED

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40

INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF


class PrimitiveError(RuntimeError):
    """一个原语失败。``api`` 与 ``code`` 会被写进报告。"""

    def __init__(self, api_name: str, code: int = 0, detail: str = "") -> None:
        self.api = api_name
        self.code = code
        self.detail = detail
        message = detail or api_name
        if code:
            message = f"{message}（错误码 {code}）" if detail else f"{api_name} 失败（错误码 {code}）"
        super().__init__(message)


@dataclass
class Allocation:
    """目标里的一块内存。"""

    address: int
    size: int
    purpose: str = ""
    released: bool = False


@dataclass
class RemoteThread:
    """一个远程线程的执行结果。"""

    tid: int
    handle: int
    status: str = "ok"          # ok | timeout
    exit_code: int | None = None

    @property
    def finished(self) -> bool:
        return self.status == "ok"

    @property
    def exception_code(self) -> int | None:
        """线程内抛了异常时，退出码是 NTSTATUS（最高位为 1）。"""
        if self.exit_code is None:
            return None
        return self.exit_code if self.exit_code >= 0x80000000 else None


@dataclass
class Transaction:
    """一次注入的事务记录：远程分配、远程线程、需要恢复的上下文。"""

    pid: int
    additions: list[Allocation] = field(default_factory=list)
    threads: list[int] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def note_allocation(self, allocation: Allocation) -> Allocation:
        self.additions.append(allocation)
        return allocation

    def note_thread(self, tid: int) -> None:
        if tid:
            self.threads.append(tid)

    def pending_allocations(self) -> list[Allocation]:
        return [item for item in self.additions if not item.released]

    def freed_count(self) -> int:
        return sum(1 for item in self.additions if item.released)


def open_process(pid: int, access: int = ACCESS_INJECT) -> int:
    """按需权限打开目标进程。"""
    result = api.OpenProcess.call(access, False, pid)
    if not result.ok:
        detail = ""
        if result.error == 87:
            detail = f"进程 {pid} 不存在，PID 可能已被复用"
        elif result.error == 5:
            detail = f"无法打开进程 {pid}：权限不足、目标受保护或被安全软件拦截"
        raise PrimitiveError("OpenProcess", result.error, detail)
    return int(result.value)


def close_handle(handle: int | None) -> None:
    if handle:
        api.CloseHandle.call(handle)


def allocate(handle: int, size: int, purpose: str = "", protect: int = PAGE_READWRITE) -> int:
    """在目标里申请内存。"""
    result = api.VirtualAllocEx.call(handle, None, size, MEM_COMMIT | MEM_RESERVE, protect)
    if not result.ok:
        raise PrimitiveError("VirtualAllocEx", result.error, f"申请 {size} 字节失败")
    return int(result.value)


def write(handle: int, address: int, data: bytes) -> int:
    """把数据写进目标，返回实际写入字节数。"""
    buffer = ctypes.create_string_buffer(bytes(data), len(data)) if data else ctypes.create_string_buffer(1)
    written = SIZE_T(0)
    result = api.WriteProcessMemory.call(handle, address, buffer, len(data), ctypes.byref(written))
    if not result.ok:
        raise PrimitiveError("WriteProcessMemory", result.error, f"写入 {len(data)} 字节失败")
    return int(written.value)


def read(handle: int, address: int, size: int) -> bytes:
    buffer = ctypes.create_string_buffer(size)
    read_count = SIZE_T(0)
    result = api.ReadProcessMemory.call(handle, address, buffer, size, ctypes.byref(read_count))
    if not result.ok:
        raise PrimitiveError("ReadProcessMemory", result.error, f"读取 {size} 字节失败")
    return buffer.raw[: int(read_count.value)]


def protect(handle: int, address: int, size: int, new_protect: int) -> int:
    """改保护属性，返回原保护属性。先把内存写成 RW 再切到 RX，避免留下 RWX。"""
    old = wt.DWORD(0)
    result = api.VirtualProtectEx.call(handle, address, size, new_protect, ctypes.byref(old))
    if not result.ok:
        raise PrimitiveError("VirtualProtectEx", result.error, f"修改 0x{address:X} 的保护属性失败")
    return int(old.value)


def free(handle: int, allocation: Allocation) -> None:
    """释放一块远程内存；已经释放过就跳过。"""
    if allocation.released:
        return
    result = api.VirtualFreeEx.call(handle, allocation.address, 0, MEM_RELEASE)
    if result.ok:
        allocation.released = True
    else:
        raise PrimitiveError("VirtualFreeEx", result.error, f"释放 0x{allocation.address:X} 失败")


def free_quietly(handle: int, allocation: Allocation, notes: list[str]) -> None:
    try:
        free(handle, allocation)
    except PrimitiveError as exc:
        notes.append(str(exc))


def create_remote_thread(handle: int, start: int, parameter: int | None) -> RemoteThread:
    """在目标里建一个线程，不等待。"""
    thread_id = wt.DWORD(0)
    result = api.CreateRemoteThread.call(
        handle, None, 0, start, parameter, 0, ctypes.byref(thread_id)
    )
    if not result.ok:
        raise PrimitiveError("CreateRemoteThread", result.error, f"起始地址 0x{start:X}")
    return RemoteThread(tid=int(thread_id.value), handle=int(result.value))


def wait_thread(thread: RemoteThread, timeout: float) -> RemoteThread:
    """等线程结束并取退出码；超时不强杀（可能持有加载器锁）。"""
    wait_ms = INFINITE if timeout <= 0 else int(timeout * 1000)
    code = api.WaitForSingleObject.call(thread.handle, wait_ms)
    if not code.ok:
        thread.status = "failed"
        return thread
    if int(code.value) == WAIT_TIMEOUT:
        thread.status = "timeout"
        return thread
    exit_code = wt.DWORD(0)
    got = api.GetExitCodeThread.call(thread.handle, ctypes.byref(exit_code))
    if not got.ok:
        raise PrimitiveError("GetExitCodeThread", got.error)
    thread.exit_code = int(exit_code.value)
    thread.status = "ok"
    return thread


def run_remote_thread(handle: int, start: int, parameter: int | None, timeout: float) -> RemoteThread:
    """建线程 -> 等待 -> 关句柄。"""
    thread = create_remote_thread(handle, start, parameter)
    try:
        return wait_thread(thread, timeout)
    finally:
        close_handle(thread.handle)


def write_and_run(handle: int, code: bytes, parameter: bytes, timeout: float, purpose: str,
                  txn: Transaction | None = None) -> RemoteThread:
    """把一段代码写进目标（RW -> RX），以 parameter 为参数执行。

    参数紧跟在代码后面，被执行的代码通过线程参数拿到它的地址。
    线程超时未结束时**不释放**这块内存：它可能还在执行。
    """
    size = len(code) + len(parameter) + 16
    address = allocate(handle, size, purpose)
    allocation = Allocation(address=address, size=size, purpose=purpose)
    if txn is not None:
        txn.note_allocation(allocation)
    thread: RemoteThread | None = None
    try:
        write(handle, address, code)
        parameter_address = address + len(code)
        if parameter:
            write(handle, parameter_address, parameter)
        protect(handle, address, len(code), PAGE_EXECUTE_READ)
        thread = run_remote_thread(handle, address, parameter_address if parameter else None, timeout)
        if txn is not None:
            txn.note_thread(thread.tid)
        return thread
    finally:
        notes = txn.notes if txn is not None else []
        if thread is not None and thread.status == "timeout":
            notes.append(f"线程 {thread.tid} 未结束，保留 0x{address:X} 上的代码（强行释放会让目标崩溃）")
        else:
            free_quietly(handle, allocation, notes)


def remote_export(
    profile: TargetProfile, module_name: str, function: str, _depth: int = 0, _refreshed: bool = False
) -> int:
    """取目标进程内某个导出的地址。

    同位数与跨位数走同一条路径：目标里的模块基址 + 该模块在磁盘上的导出 RVA。
    这样不依赖本进程的模块布局，32 位目标也能正确取到 32 位函数地址。

    画像里的模块列表可能采集得偏早（刚启动的进程会枚举到不完整的列表），
    所以找不到模块时会重新枚举一次再找。
    """
    if _depth > 8:
        raise PrimitiveError("remote_export", 0, f"导出转发链过深：{module_name}!{function}")
    module = profile.module_named(module_name)
    if module is None and not _refreshed:
        try:
            profile.modules = target.modules_of(profile.pid)
        except target.TargetError:
            pass
        return remote_export(profile, module_name, function, _depth, True)
    if module is None:
        if not profile.modules:
            raise PrimitiveError(
                "remote_export",
                0,
                f"目标模块列表为空（挂起创建的进程枚举不到模块），取不到 {module_name} 的地址；"
                "这类目标需要 PEB 级枚举，属于阶段 3 的 R6/R7",
            )
        raise PrimitiveError("remote_export", 0, f"目标里没有加载 {module_name}")
    rva, forwarder = pe.export_rva_in_file(module.path, function)
    if forwarder:
        if "." not in forwarder:
            raise PrimitiveError("remote_export", 0, f"{module_name}!{function} 的转发目标无法解析：{forwarder}")
        target_module, target_function = forwarder.split(".", 1)
        return remote_export(profile, target_module, target_function, _depth + 1, True)
    if rva is None:
        raise PrimitiveError("remote_export", 0, f"{module_name} 没有导出 {function}")
    return module.base + rva


def find_module_by_path(modules: Iterable[Module], path: str) -> Module | None:
    wanted = _normalize(path)
    for module in modules:
        if _normalize(module.path) == wanted:
            return module
    return None


def _normalize(path: str) -> str:
    return path.replace("/", "\\").lower()


def settle(pid: int, seconds: float, poll: float = 0.25) -> tuple[bool, list[str]]:
    """L3 稳定观察：观察期内目标是否还活着。返回（是否稳定, 告警）。"""
    if seconds <= 0:
        return (True, [])
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _process_alive(pid):
            return (False, [f"观察期内目标进程 {pid} 已退出"])
        time.sleep(min(poll, max(0.0, deadline - time.monotonic())))
    if not _process_alive(pid):
        return (False, [f"观察期末目标进程 {pid} 已退出"])
    return (True, [])


def _process_alive(pid: int) -> bool:
    try:
        return psutil.Process(pid).is_running()
    except psutil.Error:
        return False

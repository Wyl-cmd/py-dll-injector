"""原语：注入的积木。

每个原语只做一件事，失败时抛 ``PrimitiveError``（带 API 名与错误码），由流水线转成报告。
``Transaction`` 负责记录本次注入在目标里留下的东西，结束时统一清理。
"""

from __future__ import annotations

import ctypes
import time
from ctypes import wintypes as wt
from dataclasses import dataclass, field
from typing import Any

import psutil

from . import pe, target
from .target import TargetProfile
from .winapi import THREADENTRY32, api

SIZE_T = ctypes.c_size_t

#: 访问权限
ACCESS_CREATE_THREAD = 0x0002
ACCESS_VM_OPERATION = 0x0008
ACCESS_VM_READ = 0x0010
ACCESS_VM_WRITE = 0x0020
ACCESS_QUERY_INFORMATION = 0x0400
ACCESS_QUERY_LIMITED = 0x1000

#: R1 这类「写路径 + 建线程」真正需要的权限，不含 VM_READ
ACCESS_SYNCHRONIZE = 0x00100000
#: 注入所需的最小权限。带 VM_READ 是手动映射要读导入解析结果、带 SYNCHRONIZE 是要在目标退出后读退出码
ACCESS_INJECT = (
    ACCESS_CREATE_THREAD | ACCESS_VM_OPERATION | ACCESS_VM_WRITE | ACCESS_VM_READ
    | ACCESS_QUERY_LIMITED | ACCESS_SYNCHRONIZE
)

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


def allocate_at(handle: int, address: int, size: int, protect: int = PAGE_READWRITE) -> int | None:
    """在指定地址申请内存；该地址被占用时返回 None（不抛异常）。"""
    result = api.VirtualAllocEx.call(handle, address, size, MEM_COMMIT | MEM_RESERVE, protect)
    return int(result.value) if result.ok else None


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


def exit_code_of(handle: int) -> int | None:
    """读进程退出码（需要在目标还活着时就用 SYNCHRONIZE 权限持有句柄）。"""
    code = wt.DWORD(0)
    result = api.GetExitCodeProcess.call(handle, ctypes.byref(code))
    return int(code.value) if result.ok else None


def settle(
    pid: int, seconds: float, poll: float = 0.25, handle: int | None = None
) -> tuple[bool, list[str], int | None]:
    """L3 稳定观察：观察期内目标是否还活着。返回（是否稳定, 告警, 退出码）。"""
    if seconds <= 0:
        return (True, [], None)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _process_alive(pid):
            return (False, [f"观察期内目标进程 {pid} 已退出"], exit_code_of(handle) if handle else None)
        time.sleep(min(poll, max(0.0, deadline - time.monotonic())))
    if not _process_alive(pid):
        return (False, [f"观察期末目标进程 {pid} 已退出"], exit_code_of(handle) if handle else None)
    return (True, [], None)


def _process_alive(pid: int) -> bool:
    try:
        return psutil.Process(pid).is_running()
    except psutil.Error:
        return False


# ---------------------------------------------------------------- 线程操作（阶段 3）

TH32CS_SNAPTHREAD = 0x00000004
THREAD_ALL_ACCESS = 0x1FFFFF
THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_QUERY_INFORMATION = 0x0040
THREAD_QUERY_LIMITED = 0x0800


class _ContextBuffer64(ctypes.Structure):
    _fields_ = [("raw", ctypes.c_uint64 * (1232 // 8))]


class _ContextBuffer32(ctypes.Structure):
    _fields_ = [("raw", ctypes.c_uint32 * (716 // 4))]

#: CONTEXT 的 CONTROL 部分（x86 与 x64 数值相同：体系标识 | 1）
CONTEXT_CONTROL = 0x00100001
#: CONTEXT 结构大小：x64 是 1232，x86 / WOW64 是 716
CONTEXT_BYTES = {64: 1232, 32: 716}
#: 指令指针在 CONTEXT 里的偏移：x64 是 Rip（0xF8），x86 是 Eip（0xB8）
IP_OFFSET = {64: 0xF8, 32: 0xB8}
#: ContextFlags 的偏移：x64 在 0x30（前面是 P1Home..P6Home），x86 在 0x00
CONTEXT_FLAGS_OFFSET = {64: 0x30, 32: 0x00}


def threads_of(pid: int) -> list[int]:
    """目标进程的线程 ID 列表。挂起创建的进程也能枚举到线程。"""
    snapshot = api.CreateToolhelp32Snapshot.call(TH32CS_SNAPTHREAD, 0)
    if not snapshot.ok:
        raise PrimitiveError("CreateToolhelp32Snapshot", snapshot.error, "枚举线程失败")
    handle = int(snapshot.value)
    entry = THREADENTRY32()
    entry.dwSize = ctypes.sizeof(THREADENTRY32)
    tids: list[int] = []
    try:
        if api.Thread32First.call(handle, ctypes.byref(entry)).ok:
            while True:
                if int(entry.th32OwnerProcessID) == pid:
                    tids.append(int(entry.th32ThreadID))
                if not api.Thread32Next.call(handle, ctypes.byref(entry)).ok:
                    break
    finally:
        api.CloseHandle.call(handle)
    return tids


def open_thread(tid: int, access: int = THREAD_ALL_ACCESS) -> int:
    result = api.OpenThread.call(access, False, tid)
    if not result.ok:
        raise PrimitiveError("OpenThread", result.error, f"打开线程 {tid} 失败")
    return int(result.value)


class ThreadContext:
    """一个线程的 CONTEXT 缓冲区。

    **必须把结构体的地址传进去（``byref``），不能传一个等值的 c_void_p**：实测后者
    GetThreadContext 会返回成功，却一个字段都不写（读回来全是 0）。这里用 ctypes 的
    数组结构体持有缓冲区，传 ``byref(self.buffer)``。
    跨位数（64 位工具操作 32 位目标的线程）必须用 Wow64 系列接口。
    """

    def __init__(self, bits: int, cross_bits: bool = False) -> None:
        if bits not in CONTEXT_BYTES:
            raise PrimitiveError("ThreadContext", 0, f"不支持的位数: {bits}")
        self.bits = bits
        self.cross = cross_bits
        if bits == 64:
            self.buffer = _ContextBuffer64()
        else:
            self.buffer = _ContextBuffer32()
        self.address = ctypes.addressof(self.buffer)

    def _pointer(self) -> Any:
        return ctypes.byref(self.buffer)

    def read(self, handle: int) -> ThreadContext:
        ctypes.memset(self.address, 0, CONTEXT_BYTES[self.bits])
        ctypes.c_uint32.from_address(self.address + CONTEXT_FLAGS_OFFSET[self.bits]).value = CONTEXT_CONTROL
        call = api.Wow64GetThreadContext if self.cross else api.GetThreadContext
        result = call.call(handle, self._pointer())
        if not result.ok:
            raise PrimitiveError(
                "Wow64GetThreadContext" if self.cross else "GetThreadContext",
                result.error,
                "读取线程上下文失败（目标可能刚退出或线程正被挂起？）",
            )
        return self

    def write(self, handle: int) -> None:
        call = api.Wow64SetThreadContext if self.cross else api.SetThreadContext
        result = call.call(handle, self._pointer())
        if not result.ok:
            raise PrimitiveError(
                "Wow64SetThreadContext" if self.cross else "SetThreadContext",
                result.error,
                "写回线程上下文失败",
            )

    @property
    def ip(self) -> int:
        holder = ctypes.c_uint64 if self.bits == 64 else ctypes.c_uint32
        return int(holder.from_address(self.address + IP_OFFSET[self.bits]).value)

    @ip.setter
    def ip(self, value: int) -> None:
        holder = ctypes.c_uint64 if self.bits == 64 else ctypes.c_uint32
        holder.from_address(self.address + IP_OFFSET[self.bits]).value = value


def suspend_thread(handle: int, cross_bits: bool = False) -> None:
    result = (api.Wow64SuspendThread if cross_bits else api.SuspendThread).call(handle)
    if not result.ok or int(result.value) == 0xFFFFFFFF:
        raise PrimitiveError("SuspendThread", result.error, "挂起线程失败")


def resume_thread(handle: int) -> None:
    result = api.ResumeThread.call(handle)
    if not result.ok or int(result.value) == 0xFFFFFFFF:
        raise PrimitiveError("ResumeThread", result.error, "恢复线程失败")


def allocate_low(handle: int, size: int, purpose: str = "") -> int:
    """在目标地址空间的低区（32 位可寻址范围）申请内存。

    64 位工具往 32 位目标里写桩代码时必须用它：32 位代码执行不了 4GB 以上的地址。
    """
    for base in (0x10000000, 0x20000000, 0x30000000, 0x40000000, 0x50000000, 0x60000000):
        result = api.VirtualAllocEx.call(handle, base, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        if result.ok:
            return int(result.value)
    raise PrimitiveError("VirtualAllocEx", 0, f"在目标低地址空间申请 {size} 字节失败（{purpose}）")


def nt_create_thread(handle: int, start: int, parameter: int | None) -> RemoteThread:
    """R2：用 NtCreateThreadEx 建线程。"""
    thread_handle = wt.HANDLE(0)
    result = api.NtCreateThreadEx.call(
        ctypes.byref(thread_handle), THREAD_ALL_ACCESS, None, handle, start, parameter, 0, 0, 0, 0, None
    )
    if not result.ok:
        dos = int(api.RtlNtStatusToDosError.call(int(result.value)).value or 0)
        raise PrimitiveError("NtCreateThreadEx", dos, f"NTSTATUS 0x{int(result.value) & 0xFFFFFFFF:08X}")
    tid_result = api.GetThreadId.call(thread_handle)
    tid = int(tid_result.value) if tid_result.ok else 0
    return RemoteThread(tid=tid, handle=int(thread_handle.value))


def rtl_create_user_thread(handle: int, start: int, parameter: int | None) -> RemoteThread:
    """R3：用 RtlCreateUserThread 建线程。"""
    thread_handle = wt.HANDLE(0)
    client_id = (ctypes.c_void_p * 2)()
    result = api.RtlCreateUserThread.call(
        handle, None, False, 0, None, None, start, parameter,
        ctypes.byref(thread_handle), ctypes.byref(client_id),
    )
    if not result.ok:
        dos = int(api.RtlNtStatusToDosError.call(int(result.value)).value or 0)
        raise PrimitiveError("RtlCreateUserThread", dos, f"NTSTATUS 0x{int(result.value) & 0xFFFFFFFF:08X}")
    tid = int(client_id[0] or 0)
    if not tid:
        tid_result = api.GetThreadId.call(thread_handle)
        tid = int(tid_result.value) if tid_result.ok else 0
    return RemoteThread(tid=tid, handle=int(thread_handle.value))


def run_thread(thread: RemoteThread, timeout: float) -> RemoteThread:
    """等待一个已经建好的线程；用法与 run_remote_thread 相同，但不负责建线程。"""
    try:
        return wait_thread(thread, timeout)
    finally:
        close_handle(thread.handle)


def queue_apc(tid: int, function: int, data: int) -> None:
    """给一个线程投递 APC。``data`` 指向的内存必须在 APC 执行前保持有效。"""
    handle = open_thread(tid, THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED)
    try:
        result = api.QueueUserAPC.call(function, handle, data)
        if not result.ok or int(result.value) == 0:
            raise PrimitiveError("QueueUserAPC", result.error, f"给线程 {tid} 投递 APC 失败")
    finally:
        close_handle(handle)


def wait_module(profile: TargetProfile, dll_path: str, timeout: float) -> target.Module | None:
    """反复枚举模块，直到要注入的 DLL 出现或超时。"""
    deadline = time.monotonic() + max(timeout, 0.5)
    while True:
        try:
            modules = target.modules_of(profile.pid)
        except target.TargetError:  # 目标可能刚启动 / 刚退出
            modules = []
        if modules:
            profile.modules = modules
            module = target.find_module(modules, dll_path)
            if module is not None:
                return module
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)

"""目标画像：进程枚举、位数、完整性级别、缓解策略、已加载模块。

所有函数都是只读的：只申请 ``PROCESS_QUERY_LIMITED_INFORMATION``（必要时再加读内存权限），
不写内存、不建线程。
"""

from __future__ import annotations

import ctypes
import os
import time
from collections.abc import Callable, Iterable
from ctypes import wintypes as wt
from dataclasses import dataclass, field

import psutil

from .winapi import (
    INTEGRITY_LEVELS,
    MEMORY_BASIC_INFORMATION,
    MODULEENTRY32W,
    SYSTEM_INFO,
    TOKEN_ELEVATION,
    TOKEN_MANDATORY_LABEL,
    api,
)
from .winapi._errors import normalize

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
THREAD_QUERY_LIMITED_INFORMATION = 0x0800

TOKEN_QUERY = 0x0008
TOKEN_ELEVATION_CLASS = 20
TOKEN_INTEGRITY_LEVEL_CLASS = 25

TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

#: ERROR_BAD_LENGTH：模块链正在变化，重试即可
ERROR_BAD_LENGTH = 24
#: 加载器就绪的判据：这个模块已在链上，就说明可以取 kernel32 里的函数地址了
LOADER_READY_MODULE = "kernel32.dll"

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARMNT = 0x01C4
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_MACHINE_IA64 = 0x0200
IMAGE_FILE_MACHINE_UNKNOWN = 0x0000
IMAGE_FILE_MACHINE_TARGET_HOST = 0x0001

#: 机器常量 -> 位数。注意这与 GetNativeSystemInfo 的 wProcessorArchitecture（9/6/12）不是一套编号
BITS_BY_MACHINE = {
    IMAGE_FILE_MACHINE_I386: 32,
    IMAGE_FILE_MACHINE_ARMNT: 32,
    IMAGE_FILE_MACHINE_AMD64: 64,
    IMAGE_FILE_MACHINE_ARM64: 64,
    IMAGE_FILE_MACHINE_IA64: 64,
}

#: 进程的缓解策略编号（PROCESS_MITIGATION_POLICY，见 SDK winnt.h）
#: 注意枚举里第 5 个是 ProcessMitigationOptionsMask，容易漏掉导致后面整体偏一位：
#: 签名策略是 8，不是 7（7 是控制流防护）。
POLICY_DYNAMIC_CODE = 2
POLICY_EXTENSION_POINT_DISABLE = 6
POLICY_CONTROL_FLOW_GUARD = 7
POLICY_SIGNATURE = 8
POLICY_IMAGE_LOAD = 10
POLICY_SHADOW_STACK = 15

POLICY_NAMES = {
    "dynamic_code": "禁止动态代码",
    "extension_point": "禁用扩展点",
    "cfg": "控制流防护",
    "signature": "仅允许微软签名镜像",
    "image_load_no_remote": "禁止远程映像",
    "image_load_prefer_system32": "优先 System32",
    "shadow_stack": "影子栈",
}


class TargetError(RuntimeError):
    """目标不可用：已退出、无权限、受保护。"""


@dataclass(frozen=True)
class Module:
    """目标里的一个已加载模块。"""

    name: str
    path: str
    base: int
    size: int

    @property
    def is_32bit_path(self) -> bool:
        return os.path.normcase(self.path).startswith(os.path.normcase(_syswow64() + os.sep))

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "path": self.path, "base": self.base, "base_hex": f"0x{self.base:X}",
                "size": self.size}


@dataclass
class TargetProfile:
    """一个目标进程的完整画像。"""

    pid: int
    name: str = ""
    image_path: str = ""
    bits: int = 0
    session_id: int = -1
    user: str = ""
    integrity: str = "未知"
    integrity_level: int = 0
    elevated: bool = False
    protected: bool = False
    policies: dict[str, bool] = field(default_factory=dict)
    modules: list[Module] = field(default_factory=list)
    modules_ok: bool = True
    create_time: float = 0.0
    query_ok: bool = True
    query_error: int = 0

    def module_named(self, name: str) -> Module | None:
        """按文件名找模块，不区分大小写。"""
        lowered = name.lower()
        for module in self.modules:
            if module.name.lower() == lowered:
                return module
        return None

    def policy_text(self) -> str:
        active = [POLICY_NAMES.get(key, str(key)) for key, on in self.policies.items() if on]
        return "、".join(active) if active else "无"

    def to_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "name": self.name,
            "image_path": self.image_path,
            "bits": self.bits,
            "session_id": self.session_id,
            "user": self.user,
            "integrity": self.integrity,
            "elevated": self.elevated,
            "protected": self.protected,
            "policies": self.policies,
            "policy_text": self.policy_text(),
            "modules": len(self.modules),
            "modules_ok": self.modules_ok,
            "create_time": self.create_time,
            "query_ok": self.query_ok,
            "query_error": self.query_error,
        }


@dataclass(frozen=True)
class ProcessRow:
    """进程列表里的一行。"""

    pid: int
    name: str
    image_path: str
    bits: int
    session_id: int
    note: str

    def to_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "name": self.name,
            "image_path": self.image_path,
            "bits": self.bits,
            "session_id": self.session_id,
            "note": self.note,
        }


def _syswow64() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64")


def find_module(modules: Iterable[Module], path: str) -> Module | None:
    """在模块列表里按路径找模块（不区分大小写）。

    先按原样比较；不相等时再把 8.3 短路径名展开成真实路径比较。同一个文件可以有两种
    写法：传进来的是 ``C:\\PROGRA~1\\x.dll``，目标里登记的可能是长路径名，反过来也一样。
    只按字符串比较会把加载成功判成「模块没找到」。
    """
    wanted = _plain_path(path)
    wanted_name = os.path.basename(wanted)
    listed = [(_plain_path(module.path), module) for module in modules]
    for candidate, module in listed:
        if candidate == wanted:
            return module
    # 值得展开比较的候选：文件名相同（可能只是写法不同），或者任一侧带短名标记「~」
    worth_resolving = any(
        os.path.basename(candidate) == wanted_name or "~" in candidate or "~" in wanted
        for candidate, _ in listed
    )
    if not worth_resolving:
        return None
    resolved_wanted = _resolved_path(wanted)
    if resolved_wanted is None:
        return None
    for candidate, module in listed:
        if _resolved_path(candidate) == resolved_wanted:
            return module
    return None


def _plain_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)).replace("/", "\\")


def _resolved_path(path: str) -> str | None:
    """展开短路径名与链接后的真实路径。网络路径不去解析：对端不可达时会卡很久。"""
    if path.startswith("\\\\"):
        return None
    try:
        return os.path.normcase(os.path.realpath(path))
    except OSError:
        return None


def open_query(pid: int) -> int:
    """以最小权限打开目标，用于查询。调用方负责 CloseHandle。"""
    result = api.OpenProcess.call(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not result.ok:
        if result.error in (87,):
            raise TargetError(f"进程 {pid} 不存在（PID 可能已被复用）")
        if result.error == 5:
            raise TargetError(f"无法打开进程 {pid}：拒绝访问（权限不足、目标受保护或被安全软件拦截）")
        raise TargetError(f"无法打开进程 {pid}：错误码 {result.error}")
    return int(result.value)


def close(handle: int) -> None:
    api.CloseHandle.call(handle)


def bitness_of_handle(handle: int) -> int:
    """判断目标进程的位数：64 或 32。"""
    process_machine = wt.WORD(0)
    native_machine = wt.WORD(0)
    result = api.IsWow64Process2.call(
        handle, ctypes.byref(process_machine), ctypes.byref(native_machine)
    )
    if result.ok:
        machine = int(process_machine.value)
        if machine == IMAGE_FILE_MACHINE_UNKNOWN:
            # 目标与本机同架构，它自己不报告具体机器
            return BITS_BY_MACHINE.get(int(native_machine.value), host_bits())
        if machine == IMAGE_FILE_MACHINE_TARGET_HOST:
            return host_bits()
        return BITS_BY_MACHINE.get(machine, host_bits())
    # 旧系统没有 IsWow64Process2
    return host_bits()


def host_bits() -> int:
    """本机操作系统的位数。"""
    info = SYSTEM_INFO()
    api.GetNativeSystemInfo.call(ctypes.byref(info))
    # wProcessorArchitecture: 0=x86, 5=ARM, 6=IA64, 9=x64, 12=ARM64
    return 64 if int(info.wProcessorArchitecture) in (6, 9, 12) else 32


def image_path_of_handle(handle: int) -> str:
    buffer = ctypes.create_unicode_buffer(1024)
    size = wt.DWORD(len(buffer))
    result = api.QueryFullProcessImageNameW.call(handle, 0, buffer, ctypes.byref(size))
    return buffer.value if result.ok else ""


def integrity_of_handle(handle: int) -> tuple[str, int]:
    """读令牌完整性级别，返回（名称, 数值）。失败返回（未知, 0）。"""
    token = wt.HANDLE()
    opened = api.OpenProcessToken.call(handle, TOKEN_QUERY, ctypes.byref(token))
    if not opened.ok:
        return ("未知", 0)
    try:
        needed = wt.DWORD(0)
        api.GetTokenInformation.call(token, TOKEN_INTEGRITY_LEVEL_CLASS, None, 0, ctypes.byref(needed))
        if not needed.value:
            return ("未知", 0)
        buffer = ctypes.create_string_buffer(max(int(needed.value), 16))
        if not api.GetTokenInformation.call(
            token, TOKEN_INTEGRITY_LEVEL_CLASS, buffer, int(needed.value), ctypes.byref(needed)
        ).ok:
            return ("未知", 0)
        label = ctypes.cast(buffer, ctypes.POINTER(TOKEN_MANDATORY_LABEL)).contents
        count_result = api.GetSidSubAuthorityCount.call(label.Label.Sid)
        if not count_result.ok or count_result.value is None:
            return ("未知", 0)
        count = int(count_result.value.contents.value)
        if count <= 0:
            return ("未知", 0)
        sub_result = api.GetSidSubAuthority.call(label.Label.Sid, count - 1)
        if not sub_result.ok or sub_result.value is None:
            return ("未知", 0)
        level = int(sub_result.value.contents.value)
        return (_integrity_name(level), level)
    finally:
        api.CloseHandle.call(token)


def _integrity_name(level: int) -> str:
    if level in INTEGRITY_LEVELS:
        return INTEGRITY_LEVELS[level]
    candidates = [value for value in INTEGRITY_LEVELS if value <= level]
    return INTEGRITY_LEVELS[max(candidates)] if candidates else "未知"


def elevated_of_handle(handle: int) -> bool:
    token = wt.HANDLE()
    if not api.OpenProcessToken.call(handle, TOKEN_QUERY, ctypes.byref(token)).ok:
        return False
    try:
        elevation = TOKEN_ELEVATION()
        needed = wt.DWORD(0)
        ok = api.GetTokenInformation.call(
            token,
            TOKEN_ELEVATION_CLASS,
            ctypes.byref(elevation),
            ctypes.sizeof(elevation),
            ctypes.byref(needed),
        )
        return bool(ok.ok and elevation.TokenIsElevated)
    finally:
        api.CloseHandle.call(token)


def protection_level(handle: int) -> int:
    """读 PS_PROTECTION 的 Level（0 表示未受保护）。读不到按 0 处理。"""
    buffer = ctypes.c_ubyte(0)
    returned = wt.ULONG(0)
    result = api.NtQueryInformationProcess.call(
        handle, 61, ctypes.byref(buffer), 1, ctypes.byref(returned)  # ProcessProtectionInformation
    )
    if result.value is None:
        return 0
    status = normalize(result.value)
    if status != 0:
        return 0
    return int(buffer.value) & 0x07


def policies_of_handle(handle: int) -> dict[str, bool]:
    """读一组缓解策略；任何一项读不到就标 False。"""

    def read(policy_id: int, bit: int = 0) -> bool:
        value = wt.DWORD(0)
        ok = api.GetProcessMitigationPolicy.call(
            handle, policy_id, ctypes.byref(value), ctypes.sizeof(value)
        )
        return bool(ok.ok and (value.value >> bit) & 1)

    return {
        "dynamic_code": read(POLICY_DYNAMIC_CODE),
        "extension_point": read(POLICY_EXTENSION_POINT_DISABLE),
        "cfg": read(POLICY_CONTROL_FLOW_GUARD),
        "signature": read(POLICY_SIGNATURE),
        "image_load_no_remote": read(POLICY_IMAGE_LOAD, 0),
        "image_load_prefer_system32": read(POLICY_IMAGE_LOAD, 2),
        "shadow_stack": read(POLICY_SHADOW_STACK),
    }


def modules_of(pid: int, attempts: int = 5) -> list[Module]:
    """枚举目标模块。用 SNAPMODULE|SNAPMODULE32，64 位进程也能看到 WOW64 目标的 32 位模块。

    模块链正在变化时快照会以 ERROR_BAD_LENGTH 失败，文档要求重试，所以这里最多试 ``attempts`` 次。
    其它错误（进程不存在 18、模块链未建立 299）直接抛出，由调用方决定是等待还是报错。
    """
    error = 0
    for attempt in range(max(1, attempts)):
        snapshot = api.CreateToolhelp32Snapshot.call(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        if not snapshot.ok:
            error = snapshot.error
        else:
            handle = int(snapshot.value)
            try:
                entry = MODULEENTRY32W()
                entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
                first = api.Module32FirstW.call(handle, ctypes.byref(entry))
                if first.ok:
                    modules = [_module_from_entry(entry)]
                    while api.Module32NextW.call(handle, ctypes.byref(entry)).ok:
                        modules.append(_module_from_entry(entry))
                    return _repair_lossy_names(pid, modules)
                error = first.error
            finally:
                api.CloseHandle.call(handle)
        if error != ERROR_BAD_LENGTH or attempt == attempts - 1:
            break
        time.sleep(0.02)
    raise TargetError(f"无法枚举进程 {pid} 的模块：错误码 {error}")


def _module_from_entry(entry: MODULEENTRY32W) -> Module:
    return Module(name=entry.szModule, path=entry.szExePath, base=entry.base, size=int(entry.modBaseSize))


#: Toolhelp32 转换不了的字符会变成它；文件名里不允许出现它，所以见到就一定是转换丢的
LOSSY_MARK = "?"


def lossy_form(text: str) -> str:
    """按系统代码页转换后的样子：表示不了的字符变成「?」，与 Toolhelp32 的行为一致。"""
    return text.encode("mbcs", "replace").decode("mbcs", "replace")


def _repair_lossy_names(pid: int, modules: list[Module]) -> list[Module]:
    """把 Toolhelp32 丢掉的字符补回来。

    Toolhelp32 的模块名与路径会经过一次系统代码页的转换，表示不了的字符变成「?」：
    英文系统上的中文文件名、中文系统上的 emoji 都是这样。实测此时注入其实是成功的，
    落位核对却因为名字对不上而判成失败。带「?」的条目改用 ``GetModuleFileNameExW``
    向目标的加载器取真实路径（按基址查询，对 32 位目标同样有效）；取不到就保留原值。
    """
    if not any(LOSSY_MARK in module.name or LOSSY_MARK in module.path for module in modules):
        return modules
    opened = api.OpenProcess.call(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not opened.ok:
        return modules
    handle = int(opened.value)
    buffer = ctypes.create_unicode_buffer(1024)
    try:

        def read_path(base: int) -> str:
            result = api.K32GetModuleFileNameExW.call(handle, base, buffer, len(buffer))
            return buffer.value if result.ok and result.value else ""

        return _repaired(modules, read_path)
    finally:
        api.CloseHandle.call(handle)


def _repaired(modules: list[Module], read_path: Callable[[int], str]) -> list[Module]:
    """只动带「?」的条目；``read_path`` 给不出路径（空串）的条目保持原样。"""
    repaired = []
    for module in modules:
        if LOSSY_MARK in module.name or LOSSY_MARK in module.path:
            path = read_path(module.base)
            if path:
                repaired.append(
                    Module(name=os.path.basename(path), path=path, base=module.base, size=module.size)
                )
                continue
        repaired.append(module)
    return repaired


def loader_ready(modules: list[Module]) -> bool:
    """加载器是否已就绪：``kernel32.dll`` 已在模块链上。

    进程刚启动的 2–3 毫秒内模块链还不存在（枚举报 18 或 299），建立过程中还可能枚举到
    **不完整**的列表。注入要取 kernel32 里的函数地址，所以以它为准，不能只看「列表非空」。
    """
    return any(module.name.lower() == LOADER_READY_MODULE for module in modules)


def session_of(pid: int) -> int:
    session = wt.DWORD(0)
    if not api.ProcessIdToSessionId.call(pid, ctypes.byref(session)).ok:
        return -1
    return int(session.value)


def user_of(pid: int) -> str:
    try:
        return psutil.Process(pid).username() or ""
    except (psutil.Error, OSError):
        return ""


def profile(pid: int, *, with_modules: bool = True, wait_modules: float = 0.0) -> TargetProfile:
    """采集一个进程的画像。

    ``wait_modules`` 大于 0 时，会在该时长内等到加载器就绪（见 :func:`loader_ready`）——
    刚启动的进程有 2–3 毫秒枚举不到模块，还可能枚举到不完整的列表；
    挂起创建的进程则一直没有模块链。等到超时就带着现有结果返回，由调用方处理。
    """
    try:
        process = psutil.Process(pid)
        create_time = process.create_time()
    except psutil.NoSuchProcess as exc:
        raise TargetError(f"进程 {pid} 不存在") from exc
    except psutil.Error as exc:
        raise TargetError(f"无法查询进程 {pid}：{exc}") from exc

    handle = open_query(pid)
    try:
        bits = bitness_of_handle(handle)
        integrity, level = integrity_of_handle(handle)
        result = TargetProfile(
            pid=pid,
            image_path=image_path_of_handle(handle),
            bits=bits,
            session_id=session_of(pid),
            user=user_of(pid),
            integrity=integrity,
            integrity_level=level,
            elevated=elevated_of_handle(handle),
            protected=protection_level(handle) != 0,
            policies=policies_of_handle(handle),
            create_time=create_time,
        )
    finally:
        close(handle)

    result.name = os.path.basename(result.image_path) or _process_name(pid)
    if with_modules:
        deadline = time.monotonic() + max(0.0, wait_modules)
        while True:
            try:
                result.modules = modules_of(pid)
                result.modules_ok = True
            except TargetError:
                # 挂起创建的进程还没建立模块链，枚举会返回 299（只复制了一部分）。
                # 这不是致命错误：调用方应先恢复进程再核对模块。
                result.modules = []
                result.modules_ok = False
            if loader_ready(result.modules) or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
    return result


def _process_name(pid: int) -> str:
    try:
        return psutil.Process(pid).name()
    except (psutil.Error, OSError):
        return ""


def list_processes(names: Iterable[str] = (), pids: Iterable[int] = ()) -> list[ProcessRow]:
    """枚举进程，附上位数与可注入性说明。

    ``names`` 非空时只保留名字里包含任一关键字的进程；``pids`` 非空时只保留这些 PID。
    """
    filters = [name.lower() for name in names if name]
    wanted_pids = {int(pid) for pid in pids}
    rows: list[ProcessRow] = []
    for process in psutil.process_iter(["pid", "name"]):
        try:
            pid = int(process.info["pid"])
            name = process.info.get("name") or ""
        except (psutil.Error, OSError, TypeError):
            continue
        if wanted_pids and pid not in wanted_pids:
            continue
        if filters and not any(word in name.lower() for word in filters):
            continue
        rows.append(row_for(pid, name))
    rows.sort(key=lambda row: (row.name.lower(), row.pid))
    return rows


def row_for(pid: int, name: str = "") -> ProcessRow:
    """取一个进程的列表行。"""
    image_path = ""
    bits = 0
    session = -1
    note = ""
    try:
        handle = open_query(pid)
    except TargetError as exc:
        return ProcessRow(pid=pid, name=name, image_path="", bits=0, session_id=-1,
                          note=_short_reason(str(exc)) or "无法打开")
    try:
        bits = bitness_of_handle(handle)
        image_path = image_path_of_handle(handle) or _fallback_path(pid)
        session = session_of(pid)
    finally:
        close(handle)
    if not name:
        name = os.path.basename(image_path) or _process_name(pid)
    note = _injectable_note(name, bits)
    return ProcessRow(pid=pid, name=name, image_path=image_path, bits=bits, session_id=session, note=note)


def _short_reason(text: str) -> str:
    for marker in ("：", ":"):
        if marker in text:
            return text.split(marker, 1)[1].strip()
    return text.strip()


def _injectable_note(name: str, bits: int) -> str:
    """给进程列表用的可注入性说明。规则与 guard 保持一致，但这里只做提示。"""
    from . import guard

    lowered = name.lower()
    if lowered in guard.HARD_DENY_NAMES:
        return "系统关键进程"
    if lowered in guard.SECURITY_PRODUCT_NAMES:
        return "安全软件"
    if lowered in guard.WARN_NAMES:
        return "桌面外壳（需确认）"
    if bits == 0:
        return "位数未知"
    if host_bits() == 32 and bits == 64:
        return "需 x64 构建"
    return ""


def _fallback_path(pid: int) -> str:
    try:
        return psutil.Process(pid).exe() or ""
    except (psutil.Error, OSError):
        return ""


def find_by_name(name: str) -> list[int]:
    """按进程名（不区分大小写，可带 .exe）找 PID。"""
    wanted = name.lower()
    if not wanted.endswith(".exe"):
        wanted_exe = wanted + ".exe"
    else:
        wanted_exe = wanted
    pids = []
    for process in psutil.process_iter(["pid", "name"]):
        try:
            current = (process.info.get("name") or "").lower()
            if current in (wanted, wanted_exe):
                pids.append(int(process.info["pid"]))
        except (psutil.Error, OSError, TypeError):
            continue
    return pids


# ---------------------------------------------------------------- PEB 级模块枚举（阶段 3）

PROCESS_BASIC_INFORMATION = 0
PROCESS_WOW64_INFORMATION = 26

#: PEB 里 Ldr 的偏移；LDR 里 InLoadOrderModuleList 的偏移
_PEB_LDR_OFFSET = {64: 0x18, 32: 0x0C}
_LDR_LIST_OFFSET = {64: 0x10, 32: 0x0C}
#: LDR_DATA_TABLE_ENTRY 各字段的偏移
_ENTRY_OFFSETS = {
    64: {"base": 0x30, "size": 0x40, "full_length": 0x48, "full_buffer": 0x50,
         "name_length": 0x58, "name_buffer": 0x60},
    32: {"base": 0x18, "size": 0x20, "full_length": 0x24, "full_buffer": 0x28,
         "name_length": 0x2C, "name_buffer": 0x30},
}


class _ProcessBasicInformation(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_long),
        ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_size_t),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_size_t),
        ("InheritedFromUniqueProcessId", ctypes.c_size_t),
    ]


def _read_memory(handle: int, address: int, size: int) -> bytes:
    buffer = ctypes.create_string_buffer(size)
    read_count = ctypes.c_size_t(0)
    result = api.ReadProcessMemory.call(handle, address, buffer, size, ctypes.byref(read_count))
    if not result.ok:
        raise TargetError(f"读取目标内存 0x{address:X} 失败：错误码 {result.error}")
    return buffer.raw[: int(read_count.value)]


def _read_pointer(handle: int, address: int, bits: int) -> int:
    return int.from_bytes(_read_memory(handle, address, bits // 8), "little")


def _read_unicode(handle: int, length_address: int, buffer_address: int, bits: int) -> str:
    length = int.from_bytes(_read_memory(handle, length_address, 2), "little")
    if not length:
        return ""
    pointer = _read_pointer(handle, buffer_address, bits)
    if not pointer:
        return ""
    raw = _read_memory(handle, pointer, length)
    return raw.decode("utf-16-le", "replace").rstrip("\x00")


def _peb_address(handle: int, pid: int, bits: int) -> int:
    if host_bits() == 64 and bits == 32:
        # WOW64 目标：ProcessBasicInformation 给的是 64 位 PEB，这里要的是 32 位 PEB
        value = ctypes.c_size_t(0)
        status = api.NtQueryInformationProcess.call(
            handle, PROCESS_WOW64_INFORMATION, ctypes.byref(value), ctypes.sizeof(value), None
        )
        if not status.ok:
            raise TargetError(f"取 WOW64 PEB 地址失败：NTSTATUS 0x{int(status.value) & 0xFFFFFFFF:08X}")
        if not value.value:
            raise TargetError(f"进程 {pid} 不是 WOW64 进程，取不到 32 位 PEB")
        return int(value.value)
    info = _ProcessBasicInformation()
    status = api.NtQueryInformationProcess.call(
        handle, PROCESS_BASIC_INFORMATION, ctypes.byref(info), ctypes.sizeof(info), None
    )
    if not status.ok:
        raise TargetError(f"取 PEB 地址失败：NTSTATUS 0x{int(status.value) & 0xFFFFFFFF:08X}")
    if not info.PebBaseAddress:
        raise TargetError(f"进程 {pid} 没有可读的 PEB（可能刚退出）")
    return int(info.PebBaseAddress)


def peb_modules(pid: int, bits: int, handle: int | None = None) -> list[Module]:
    """直接从 PEB 的加载器链读模块列表。

    挂起创建的进程用 Toolhelp 枚举不到模块（错误 299），但 PEB 里的链已经建好一部分，
    足以拿到 ``kernel32`` 的基址。32 位目标从 64 位工具读时走 32 位 PEB。
    """
    own = handle is None
    if own:
        opened = api.OpenProcess.call(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
        if not opened.ok:
            raise TargetError(f"无法打开进程 {pid} 读 PEB：错误码 {opened.error}")
        handle = int(opened.value)
    try:
        peb = _peb_address(handle, pid, bits)
        ldr = _read_pointer(handle, peb + _PEB_LDR_OFFSET[bits], bits)
        if not ldr:
            raise TargetError("PEB 里的加载器指针为空")
        head = ldr + _LDR_LIST_OFFSET[bits]
        offsets = _ENTRY_OFFSETS[bits]
        modules: list[Module] = []
        entry = _read_pointer(handle, head, bits)
        for _ in range(2048):
            if not entry or entry == head:
                break
            base = _read_pointer(handle, entry + offsets["base"], bits)
            size = int.from_bytes(_read_memory(handle, entry + offsets["size"], 4), "little")
            path = _read_unicode(handle, entry + offsets["full_length"], entry + offsets["full_buffer"], bits)
            name = _read_unicode(handle, entry + offsets["name_length"], entry + offsets["name_buffer"], bits)
            if base:
                modules.append(
                    Module(name=name or os.path.basename(path), path=path or name, base=base, size=size)
                )
            entry = _read_pointer(handle, entry, bits)
        return modules
    finally:
        if own:
            api.CloseHandle.call(handle)


# ---------------------------------------------------------------- 扫描内存里的导出（阶段 3）

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100


def _readable(protect: int) -> bool:
    return not (protect & (PAGE_NOACCESS | PAGE_GUARD))


def _read_name(handle: int, address: int) -> bytes:
    """按 32 字节一块读，遇到 NUL 为止。导出名都很短。"""
    collected = b""
    for _ in range(4):
        chunk = _read_memory(handle, address + len(collected), 32)
        if b"\x00" in chunk:
            return collected + chunk.split(b"\x00", 1)[0]
        collected += chunk
    return collected


def _image_export_rva(handle: int, base: int, bits: int, function: str) -> int | None:
    """在一个已映射的映像里找导出函数的 RVA；不是 PE 或没有这个导出时返回 None。"""
    try:
        if _read_memory(handle, base, 2) != b"MZ":
            return None
        e_lfanew = int.from_bytes(_read_memory(handle, base + 0x3C, 4), "little")
        if _read_memory(handle, base + e_lfanew, 4) != b"PE\x00\x00":
            return None
        optional = base + e_lfanew + 24
        magic = int.from_bytes(_read_memory(handle, optional, 2), "little")
        if magic != (0x20B if bits == 64 else 0x10B):
            return None
        data_dir = optional + (112 if bits == 64 else 96)
        export_rva = int.from_bytes(_read_memory(handle, data_dir, 4), "little")
        export_size = int.from_bytes(_read_memory(handle, data_dir + 4, 4), "little")
        if not export_rva or not export_size:
            return None
        directory = base + export_rva
        count_names = int.from_bytes(_read_memory(handle, directory + 0x18, 4), "little")
        if count_names > 4096:
            return None
        names = int.from_bytes(_read_memory(handle, directory + 0x20, 4), "little")
        ordinals = int.from_bytes(_read_memory(handle, directory + 0x24, 4), "little")
        functions = int.from_bytes(_read_memory(handle, directory + 0x1C, 4), "little")
        names_table = _read_memory(handle, base + names, 4 * count_names)
        wanted = function.lower().encode("ascii")
        for index in range(count_names):
            name_rva = int.from_bytes(names_table[index * 4: index * 4 + 4], "little")
            if not name_rva:
                continue
            if _read_name(handle, base + name_rva).lower() == wanted:
                ordinal = int.from_bytes(_read_memory(handle, base + ordinals + index * 2, 2), "little")
                return int.from_bytes(_read_memory(handle, base + functions + ordinal * 4, 4), "little")
        return None
    except TargetError:
        return None


def find_export_by_scan(pid: int, function: str, bits: int, limit: int | None = None) -> tuple[int, int] | None:
    """扫描目标已映射的映像，找到导出 ``function`` 的模块基址与 RVA。

    挂起创建的进程里 PEB 的加载器链是空的、Toolhelp 也枚举不到模块，但 ntdll 已经映射。
    这是 R6 / R7 拿到 ``LdrLoadDll`` 地址的唯一途径。
    """
    if limit is None:
        # 64 位进程的 ntdll 在 0x7FF... 一带的高地址；32 位目标最多 4GB
        limit = 0x7FFFFFFFFFFF if bits == 64 else 0xFFFFFFFF
    opened = api.OpenProcess.call(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not opened.ok:
        raise TargetError(f"无法打开进程 {pid} 扫描映像：错误码 {opened.error}")
    handle = int(opened.value)
    info = MEMORY_BASIC_INFORMATION()
    size = ctypes.sizeof(MEMORY_BASIC_INFORMATION)
    address = 0
    try:
        while address < limit:
            result = api.VirtualQueryEx.call(handle, address, ctypes.byref(info), size)
            if not result.ok or not result.value:
                break
            base = int(info.BaseAddress or 0)
            region = int(info.RegionSize or 0)
            if region <= 0:
                break
            if info.State == MEM_COMMIT and info.Type == MEM_IMAGE and _readable(int(info.Protect)):
                rva = _image_export_rva(handle, base, bits, function)
                if rva is not None:
                    return (base, rva)
            address = base + region
        return None
    finally:
        api.CloseHandle.call(handle)


def region_of(pid: int, address: int) -> dict[str, int] | None:
    """查一块内存区域的状态（用手动映射的落位核对）。"""
    opened = api.OpenProcess.call(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not opened.ok:
        return None
    handle = int(opened.value)
    info = MEMORY_BASIC_INFORMATION()
    try:
        result = api.VirtualQueryEx.call(
            handle, address, ctypes.byref(info), ctypes.sizeof(MEMORY_BASIC_INFORMATION)
        )
        if not result.ok or not result.value:
            return None
        return {
            "base": int(info.BaseAddress or 0),
            "size": int(info.RegionSize or 0),
            "state": int(info.State),
            "protect": int(info.Protect),
            "type": int(info.Type),
        }
    finally:
        api.CloseHandle.call(handle)

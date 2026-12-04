"""阶段 4：远程调用目标里的函数。

参数：整数，或 ``s:文本``（UTF-16 字符串，传给宽字符接口）与 ``a:文本``（ANSI 字符串）。
返回值用一块目标内存带回，不受「线程退出码只有 32 位」的限制。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union

from . import pe, primitives, shellcode, target
from .primitives import Allocation, PrimitiveError
from .target import TargetProfile

Argument = Union[int, str]


@dataclass
class RemoteCall:
    """一次远程调用的结果。"""

    function: str
    address: int
    value: int
    raw: bytes
    tid: int
    status: str

    def render(self) -> str:
        bits = len(self.raw) * 8
        return f"{self.function} 返回：{self.value}（0x{self.value & ((1 << bits) - 1):0{bits // 4}X}）"


def encode_argument(profile: TargetProfile, value: Argument) -> bytes:
    """把一个参数编码成目标里要写入的内容（字符串参数返回字符串本身）。"""
    if isinstance(value, int):
        return value.to_bytes(profile.bits // 8, "little", signed=value < 0)
    if value.startswith("s:"):
        return value[2:].encode("utf-16-le") + b"\x00\x00"
    if value.startswith("a:"):
        return value[2:].encode("mbcs", "replace") + b"\x00"
    raise ValueError(f"不认识的参数写法：{value!r}（整数直接写；字符串用 s: 或 a: 前缀）")


def parse_arguments(text: str) -> list[Argument]:
    """逗号分隔；整数支持 0x 前缀，其余按 ANSI 字符串处理。"""
    if not text.strip():
        return []
    values: list[Argument] = []
    for part in text.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            values.append(int(item, 0))
        except ValueError:
            values.append(item if item[:2] in ("s:", "a:") else f"a:{item}")
    return values


def call_address(
    handle: int,
    profile: TargetProfile,
    address: int,
    arguments: list[Argument],
    timeout: float,
    *,
    cdecl: bool = True,
) -> int:
    """按地址在目标里调用一个函数，返回指针宽度的返回值。"""
    value, _ = _call(handle, profile, address, arguments, timeout, cdecl)
    return value


def call_export(
    pid: int,
    dll: str,
    function: str,
    arguments: list[Argument],
    *,
    timeout: float = 5.0,
    cdecl: bool = True,
    profile: TargetProfile | None = None,
) -> RemoteCall:
    """在目标里调用 ``dll!function``。``dll`` 可以是模块名，也可以是磁盘路径。"""
    profile = profile or target.profile(pid, wait_modules=1.0)
    module_name = dll.rsplit("\\", 1)[-1] if "\\" in dll or "/" in dll else dll
    module = profile.module_named(module_name)
    if module is None:
        raise PrimitiveError("远程调用", 0, f"目标里没有加载 {module_name}")
    try:
        address = primitives.remote_export(profile, module.name, function)
    except PrimitiveError as exc:
        raise PrimitiveError("远程调用", exc.code, exc.detail) from exc

    handle = primitives.open_process(pid, primitives.ACCESS_INJECT | primitives.ACCESS_VM_READ)
    try:
        value, tid = _call(handle, profile, address, arguments, timeout, cdecl)
    finally:
        primitives.close_handle(handle)
    raw = value.to_bytes(profile.bits // 8, "little")
    return RemoteCall(function=function, address=address, value=value, raw=raw, tid=tid, status="ok")


def _call(
    handle: int,
    profile: TargetProfile,
    address: int,
    arguments: list[Argument],
    timeout: float,
    cdecl: bool,
) -> tuple[int, int]:
    word = profile.bits // 8
    strings: list[Allocation] = []
    data_size = word * (len(arguments) + 1)
    data = primitives.allocate(handle, data_size, "远程调用参数")
    data_allocation = Allocation(address=data, size=data_size, purpose="远程调用参数")
    code_allocation: Allocation | None = None
    try:
        blob = bytearray(data_size)
        for index, argument in enumerate(arguments):
            raw = encode_argument(profile, argument)
            if isinstance(argument, int):
                blob[index * word: (index + 1) * word] = raw
                continue
            # 字符串单独申请（跨位数时必须落在 4GB 以下）
            cross = profile.bits != target.host_bits()
            address_of_string = (
                primitives.allocate_low(handle, len(raw), "远程调用字符串")
                if cross
                else primitives.allocate(handle, len(raw), "远程调用字符串")
            )
            allocated = Allocation(address=address_of_string, size=len(raw), purpose="远程调用字符串")
            strings.append(allocated)
            primitives.write(handle, address_of_string, raw)
            blob[index * word: (index + 1) * word] = address_of_string.to_bytes(word, "little")
        primitives.write(handle, data, bytes(blob))

        out = data + word * len(arguments)
        stub = shellcode.call_stub(profile.bits, address, len(arguments), data, out, cdecl)
        code = primitives.allocate(handle, len(stub), "远程调用桩")
        code_allocation = Allocation(address=code, size=len(stub), purpose="远程调用桩")
        primitives.write(handle, code, stub)
        primitives.protect(handle, code, len(stub), primitives.PAGE_EXECUTE_READ)
        thread = primitives.run_remote_thread(handle, code, None, timeout)
        if thread.status != "ok":
            raise PrimitiveError("远程调用", 0, f"调用线程 {thread.tid} 没有在 {timeout:g} 秒内结束")
        raw_value = primitives.read(handle, out, word)
        return int.from_bytes(raw_value, "little"), thread.tid
    finally:
        for allocated in strings:
            primitives.free_quietly(handle, allocated, [])
        if code_allocation is not None:
            primitives.free_quietly(handle, code_allocation, [])
        primitives.free_quietly(handle, data_allocation, [])


def dll_export_exists(dll_path: str, function: str) -> bool:
    """磁盘上的 DLL 有没有这个导出（调用前给个更清楚的提示）。"""
    info = pe.analyze(dll_path)
    return function.lower() in {name.lower() for name in info.exports}

"""R10 手动映射：不经加载器，自己把 PE 映像映射进目标。

流程：本地按节区拼出映像 → 处理基址重定位 → 解析导入表（在目标里调 LoadLibraryW /
GetProcAddress）→ 一次写入目标 → 按节区设权限 → 登记 x64 异常表 → 调 DllMain。

已知不支持（遇到时明确拒绝，不假装成功）：带 TLS 回调的 DLL、开启 CFG 的目标。
"""

from __future__ import annotations

import struct

import pefile

from . import primitives, remote
from .primitives import Allocation, PrimitiveError
from .target import TargetProfile

IMAGE_SCN_MEM_EXECUTE = 0x20000000
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
#: 数据目录索引
DIR_EXCEPTION = 3
DIR_BASERELOC = 5
DIR_TLS = 9


class MapError(PrimitiveError):
    """手动映射失败。"""


def has_tls_callbacks(pe_obj: pefile.PE) -> bool:
    try:
        tls = pe_obj.DIRECTORY_ENTRY_TLS
    except AttributeError:
        return False
    callbacks = getattr(tls.struct, "AddressOfCallBacks", 0)
    return bool(callbacks)


def map_dll(
    profile: TargetProfile,
    handle: int,
    dll_path: str,
    timeout: float,
    txn=None,
) -> int:
    """把 DLL 映射进目标并执行 DllMain，返回映像基址。"""
    pe_obj = pefile.PE(dll_path, fast_load=False)
    try:
        return _map(profile, handle, dll_path, timeout, txn, pe_obj)
    finally:
        pe_obj.close()


def _map(profile, handle, dll_path, timeout, txn, pe_obj: pefile.PE) -> int:
    if has_tls_callbacks(pe_obj):
        raise MapError("手动映射", 0, "该 DLL 带 TLS 回调，手动映射暂不支持（已知不支持清单）")

    size = pe_obj.OPTIONAL_HEADER.SizeOfImage
    headers = pe_obj.OPTIONAL_HEADER.SizeOfHeaders
    preferred = pe_obj.OPTIONAL_HEADER.ImageBase
    with open(dll_path, "rb") as stream:
        raw = stream.read()

    image = bytearray(size)
    image[:headers] = raw[:headers]
    for section in pe_obj.sections:
        data = section.get_data()
        start = section.VirtualAddress
        image[start: start + len(data)] = data

    base = primitives.allocate_at(handle, preferred, size)
    if base is None:
        base = primitives.allocate(handle, size)
    allocation = Allocation(address=base, size=size, purpose="手动映射的映像")
    if txn is not None:
        txn.note_allocation(allocation)

    delta = base - preferred
    if delta:
        _relocate(pe_obj, image, delta)
    _resolve_imports(profile, handle, pe_obj, image, timeout)

    primitives.write(handle, base, bytes(image))
    _protect_sections(handle, pe_obj, base)
    if profile.bits == 64:
        _register_exception_table(profile, handle, pe_obj, base, timeout)

    entry = pe_obj.OPTIONAL_HEADER.AddressOfEntryPoint
    if entry:
        result = remote.call_address(
            handle,
            profile,
            base + entry,
            [base, 1, 0],  # DLL_PROCESS_ATTACH
            timeout,
            cdecl=profile.bits == 64,  # x86 上 DllMain 是 WINAPI（stdcall）
        )
        if result == 0:
            raise MapError("手动映射", 0, "DllMain 返回 FALSE，目标拒绝了这次加载")

    allocation.released = True  # 映像要常驻，不参与回滚释放
    return base


def _relocate(pe_obj: pefile.PE, image: bytearray, delta: int) -> None:
    directory = pe_obj.OPTIONAL_HEADER.DATA_DIRECTORY[DIR_BASERELOC]
    if not directory.VirtualAddress or not directory.Size:
        raise MapError("手动映射", 0, "DLL 没有重定位表，而首选基址已被占用")
    data = pe_obj.get_data(directory.VirtualAddress, directory.Size)
    offset = 0
    bits = 64 if pe_obj.OPTIONAL_HEADER.Magic == 0x20B else 32
    while offset + 8 <= len(data):
        page, block = struct.unpack_from("<II", data, offset)
        if block < 8:
            break
        for index in range((block - 8) // 2):
            entry = struct.unpack_from("<H", data, offset + 8 + index * 2)[0]
            kind = entry >> 12
            where = page + (entry & 0x0FFF)
            if kind == 0:
                continue
            if bits == 32 and kind == 3:          # HIGHLOW
                value = struct.unpack_from("<I", image, where)[0]
                struct.pack_into("<I", image, where, (value + delta) & 0xFFFFFFFF)
            elif bits == 64 and kind == 10:       # DIR64
                value = struct.unpack_from("<Q", image, where)[0]
                struct.pack_into("<Q", image, where, (value + delta) & 0xFFFFFFFFFFFFFFFF)
            else:
                raise MapError("手动映射", 0, f"不支持的基址重定位类型 {kind}（偏移 0x{where:X}）")
        offset += block


def _resolve_imports(profile: TargetProfile, handle: int, pe_obj: pefile.PE, image: bytearray, timeout: float) -> None:
    load_library = primitives.remote_export(profile, "kernel32.dll", "LoadLibraryW")
    get_proc = primitives.remote_export(profile, "kernel32.dll", "GetProcAddress")
    word = profile.bits // 8
    fmt = "<Q" if word == 8 else "<I"
    for entry in getattr(pe_obj, "DIRECTORY_ENTRY_IMPORT", []):
        name = entry.dll.decode("ascii", "replace")
        module = remote.call_address(
            handle, profile, load_library, [f"s:{name}"], timeout, cdecl=False
        )
        if not module:
            raise MapError("手动映射", 0, f"目标里加载依赖 {name} 失败")
        for imported in entry.imports:
            if imported.name:
                label = imported.name.decode("ascii", "replace")
                address = remote.call_address(
                    handle, profile, get_proc, [module, f"a:{label}"], timeout, cdecl=False
                )
            else:
                label = f"#{imported.ordinal}"
                address = remote.call_address(
                    handle, profile, get_proc, [module, imported.ordinal], timeout, cdecl=False
                )
            if not address:
                raise MapError("手动映射", 0, f"解析导入 {name}!{label} 失败")
            # pefile 在不同版本里给的是 RVA 或 VA：大于等于基址的按 VA 处理
            offset = imported.address
            if offset >= pe_obj.OPTIONAL_HEADER.ImageBase:
                offset -= pe_obj.OPTIONAL_HEADER.ImageBase
            struct.pack_into(fmt, image, offset, address)


def _protect_sections(handle: int, pe_obj: pefile.PE, base: int) -> None:
    primitives.protect(handle, base, pe_obj.OPTIONAL_HEADER.SizeOfHeaders, PAGE_READONLY)
    for section in pe_obj.sections:
        size = section.Misc_VirtualSize or section.SizeOfRawData
        if size <= 0:
            continue
        executable = bool(section.Characteristics & IMAGE_SCN_MEM_EXECUTE)
        protect = primitives.PAGE_EXECUTE_READ if executable else PAGE_READWRITE
        primitives.protect(handle, base + section.VirtualAddress, size, protect)


def _register_exception_table(
    profile: TargetProfile, handle: int, pe_obj: pefile.PE, base: int, timeout: float
) -> None:
    directory = pe_obj.OPTIONAL_HEADER.DATA_DIRECTORY[DIR_EXCEPTION]
    if not directory.VirtualAddress or not directory.Size:
        return
    count = directory.Size // 12  # RUNTIME_FUNCTION 是 12 字节
    try:
        add_table = primitives.remote_export(profile, "ntdll.dll", "RtlAddFunctionTable")
    except PrimitiveError:
        return
    ok = remote.call_address(
        handle, profile, add_table, [base + directory.VirtualAddress, count, base], timeout, cdecl=False
    )
    if not ok:
        raise MapError("手动映射", 0, "登记 x64 异常表失败（RtlAddFunctionTable 返回 0）")

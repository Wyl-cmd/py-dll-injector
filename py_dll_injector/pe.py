"""PE 解析：位数、导出、依赖、重定位、CFG、TLS、是否托管程序集。

预检要回答的问题几乎都在这里：这个 DLL 能不能进目标、进去之后靠什么工作、
手动映射时哪些结构必须重建。
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

import pefile

MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
}

BITS_BY_MACHINE = {0x014C: 32, 0x8664: 64, 0x01C4: 32, 0xAA64: 64}

IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

#: 反射式加载器常用的导出名
REFLECTIVE_EXPORTS = ("ReflectiveLoader", "__ReflectiveLoader")

#: 加载器类手法一定用到的导出（DLL 有就用，没有也能加载）
SDK_EXPORTS = ("PyInjector_Ping", "PyInjector_OnInject", "PyInjector_OnEject")


class PeError(RuntimeError):
    """文件不是合法 PE，或读不出来。"""


@dataclass
class DllInfo:
    """一个 DLL 的静态信息。"""

    path: str
    size: int = 0
    sha256: str = ""
    machine: int = 0
    bits: int = 0
    is_dll: bool = False
    is_managed: bool = False
    exports: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    has_reloc: bool = False
    has_tls: bool = False
    has_seh: bool = False
    cfg_enabled: bool = False
    has_signature: bool | None = None
    truthful_signature: bool = False
    signer: str = ""

    @property
    def arch(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"未知(0x{self.machine:04X})")

    @property
    def has_reflective_loader(self) -> bool:
        lowered = {name.lower() for name in self.exports}
        return any(name.lower() in lowered for name in REFLECTIVE_EXPORTS)

    @property
    def sdk_exports(self) -> list[str]:
        lowered = {name.lower(): name for name in self.exports}
        return [lowered[name.lower()] for name in SDK_EXPORTS if name.lower() in lowered]

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "arch": self.arch,
            "bits": self.bits,
            "is_dll": self.is_dll,
            "is_managed": self.is_managed,
            "exports": len(self.exports),
            "has_reflective_loader": self.has_reflective_loader,
            "sdk_exports": self.sdk_exports,
            "imports": self.imports,
            "has_reloc": self.has_reloc,
            "has_tls": self.has_tls,
            "has_seh": self.has_seh,
            "cfg_enabled": self.cfg_enabled,
            "has_signature": self.has_signature,
            "truthful_signature": self.truthful_signature,
            "signer": self.signer,
        }


def analyze(path: str, *, digest: bool = True) -> DllInfo:
    """解析一个 PE 文件。"""
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise PeError(f"文件不存在：{path}")

    try:
        pe = pefile.PE(path, fast_load=False)
    except pefile.PEFormatError as exc:
        raise PeError(f"不是有效的 PE 文件：{exc}") from exc

    try:
        info = DllInfo(path=path, size=os.path.getsize(path))
        if digest:
            info.sha256 = _sha256(path)
        info.machine = int(pe.FILE_HEADER.Machine)
        info.bits = BITS_BY_MACHINE.get(info.machine, 0)
        info.is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)  # IMAGE_FILE_DLL

        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        info.exports = _exports(pe)
        info.imports = _imports(pe)
        info.has_reloc = _has_directory(directories, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"])
        info.has_tls = _has_directory(directories, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"])
        info.has_seh = _has_directory(directories, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"])
        info.is_managed = _has_directory(
            directories, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
        )
        flags = int(getattr(pe.OPTIONAL_HEADER, "DllCharacteristics", 0))
        info.cfg_enabled = bool(flags & IMAGE_DLLCHARACTERISTICS_GUARD_CF)
        return info
    finally:
        pe.close()


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _has_directory(directories: object, index: int) -> bool:
    try:
        return int(directories[index].VirtualAddress) != 0
    except (IndexError, AttributeError, TypeError):
        return False


def _exports(pe: pefile.PE) -> list[str]:
    names: list[str] = []
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if directory is None:
        return names
    for symbol in directory.symbols:
        if symbol.name:
            names.append(symbol.name.decode("utf-8", "replace"))
    return names


def _imports(pe: pefile.PE) -> list[str]:
    names: set[str] = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        if entry.dll:
            names.add(entry.dll.decode("utf-8", "replace"))
    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
        if entry.dll:
            names.add(entry.dll.decode("utf-8", "replace"))
    return sorted(names)


def export_rva(info_or_pe: object, name: str) -> int | None:
    """取导出的 RVA；转发导出的 RVA 指向转发器字符串，调用方需自行判断。"""
    pe = info_or_pe
    forwarders = {symbol.name.decode("utf-8", "replace"): symbol for symbol in getattr(
        getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []
    ) if symbol.name}
    symbol = forwarders.get(name)
    if symbol is None:
        return None
    return int(symbol.address)


def export_rva_in_file(path: str, name: str) -> tuple[int | None, str | None]:
    """从磁盘上的模块取一个导出的 RVA 与转发目标；找不到返回 (None, None)。

    调用方用「目标里的模块基址 + 这里的 RVA」得到目标进程内的函数地址，
    所以必须用目标实际加载的那个文件（例如 32 位目标要读 SysWOW64 下的版本）。
    """
    try:
        pe = pefile.PE(path, fast_load=True)
    except (pefile.PEFormatError, OSError):
        return (None, None)
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
        )
        for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []):
            if symbol.name and symbol.name.decode("utf-8", "replace") == name:
                forwarder = symbol.forwarder.decode("utf-8", "replace") if symbol.forwarder else None
                return (int(symbol.address), forwarder)
        return (None, None)
    finally:
        pe.close()


def find_forwarder(pe: pefile.PE, name: str) -> str | None:
    """若该导出是转发器，返回 ``DLL.函数``；否则返回 None。"""
    for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []):
        if symbol.name and symbol.name.decode("utf-8", "replace") == name:
            return symbol.forwarder.decode("utf-8", "replace") if symbol.forwarder else None
    return None


def rva_to_offset(path: str, rva: int) -> int | None:
    """把 RVA 换算成文件偏移（反射式注入要在原始文件缓冲区里定位加载器代码）。"""
    try:
        binary = pefile.PE(path, fast_load=True)
    except (pefile.PEFormatError, OSError):
        return None
    try:
        for section in binary.sections:
            start = int(section.VirtualAddress)
            if start <= rva < start + max(int(section.Misc_VirtualSize), int(section.SizeOfRawData)):
                return int(section.PointerToRawData) + (rva - start)
        return int(rva)  # 落在头部时 RVA 与文件偏移一致
    finally:
        binary.close()

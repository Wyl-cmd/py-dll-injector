"""R10：手动映射——不经加载器，自己把映像映射进目标（详见 mapper.py）。"""

from __future__ import annotations

import pefile

from .. import mapper
from ..primitives import PrimitiveError
from ..report import PASSED, Level
from .base import InjectionFailure, Recipe, RecipeContext, register


@register
class ManualMap(Recipe):
    id = "R10"
    name = "手动映射（不经加载器）"
    entry = "直接把 PE 映像映射进目标"
    transfer = "新建远程线程执行映射后的 DllMain"
    timing = "运行中"
    traces = "模块表无记录；私有内存里有完整映像；新线程（起始地址在私有内存）"
    no_loader = True

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        if ctx.launch is not None:
            return (False, "R10 用于运行中的目标")
        if not ctx.dll.has_reloc:
            return (False, "DLL 没有重定位表：映射后无法修正基址")
        if ctx.profile.policies.get("cfg"):
            return (False, "目标开启了控制流防护（CFG），手动映射暂不支持")
        try:
            binary = pefile.PE(ctx.dll_path, fast_load=False)
            try:
                if mapper.has_tls_callbacks(binary):
                    return (False, "DLL 带 TLS 回调，手动映射暂不支持（已知不支持清单）")
            finally:
                binary.close()
        except (OSError, pefile.PEFormatError) as exc:
            return (False, f"读不出 DLL：{exc}")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        try:
            base = mapper.map_dll(ctx.profile, ctx.handle, ctx.dll_path, ctx.timeout, ctx.txn)
        except PrimitiveError as exc:
            raise InjectionFailure(exc.api, exc.code, exc.detail) from exc
        ctx.report.module_base = base
        ctx.report.mark(Level.L0, PASSED)
        ctx.txn.notes.append(f"手动映射：映像在 0x{base:X}，目标模块表里没有记录")

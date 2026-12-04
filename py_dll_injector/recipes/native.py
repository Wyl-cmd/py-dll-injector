"""R9：原生加载桩——在目标私有内存里调用 LoadLibraryExW（ALTERED_SEARCH_PATH）。"""

from __future__ import annotations

from .. import primitives, shellcode
from ..primitives import PrimitiveError
from ..report import PASSED, Level
from ..winapi import api
from .base import InjectionFailure, Recipe, RecipeContext, register

LOAD_WITH_ALTERED_SEARCH_PATH = 0x00000008


@register
class NativeLoaderStub(Recipe):
    id = "R9"
    name = "原生加载桩（LoadLibraryExW + ALTERED_SEARCH_PATH）"
    entry = "桩在目标内调用加载器"
    transfer = "新建远程线程执行私有内存里的桩"
    timing = "运行中"
    traces = "新线程（起始地址在私有内存）；模块表新增一项；桩与路径缓冲（用后释放）"

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        for api_name in ("LoadLibraryExW", "GetLastError"):
            if not getattr(api, api_name).available():
                return (False, f"目标系统上没有 {api_name}")
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        try:
            load_ex = primitives.remote_export(ctx.profile, "kernel32.dll", "LoadLibraryExW")
            get_last_error = primitives.remote_export(ctx.profile, "kernel32.dll", "GetLastError")
        except PrimitiveError as exc:
            raise InjectionFailure(exc.api, exc.code, exc.detail) from exc

        code = shellcode.loader_stub(ctx.bits, load_ex, get_last_error, LOAD_WITH_ALTERED_SEARCH_PATH)
        parameter = ctx.dll_path.encode("utf-16-le") + b"\x00\x00"
        thread = primitives.write_and_run(ctx.handle, code, parameter, ctx.timeout, "加载桩", ctx.txn)
        if thread.status == "timeout":
            raise InjectionFailure(
                "WaitForSingleObject", 0, f"加载桩线程 {thread.tid} 在 {ctx.timeout:g} 秒内没有结束"
            )
        ctx.report.exit_code = thread.exit_code
        if thread.exit_code == shellcode.DIAG_OK:
            ctx.report.mark(Level.L0, PASSED)
            return
        code_value = int(thread.exit_code or 0)
        raise InjectionFailure(
            "LoadLibraryExW",
            code_value,
            f"加载桩返回 0x{code_value:08X}（成功应为 0x{shellcode.DIAG_OK:08X}）",
            diagnose=code_value == 0,
        )

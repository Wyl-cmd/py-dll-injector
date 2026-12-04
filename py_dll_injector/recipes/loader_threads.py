"""R2 / R3：用原生接口新建线程，其余与 R1 相同。"""

from __future__ import annotations

from .. import primitives
from .base import Recipe, register
from .common import run_loader_thread


@register
class NtCreateThread(Recipe):
    id = "R2"
    name = "NtCreateThreadEx + LoadLibraryW"
    entry = "磁盘路径交给目标自己的加载器"
    transfer = "NtCreateThreadEx 新建线程"
    timing = "运行中"
    traces = "新线程（起始地址在 kernel32 内）；模块表新增一项；路径缓冲（用后释放）"

    def run(self, ctx) -> None:
        run_loader_thread(
            ctx,
            lambda load_library, address: primitives.nt_create_thread(ctx.handle, load_library, address),
            "NtCreateThreadEx",
        )


@register
class RtlCreateUserThread(Recipe):
    id = "R3"
    name = "RtlCreateUserThread + LoadLibraryW"
    entry = "磁盘路径交给目标自己的加载器"
    transfer = "RtlCreateUserThread 新建线程"
    timing = "运行中"
    traces = "新线程（起始地址在 kernel32 内）；模块表新增一项；路径缓冲（用后释放）"

    def run(self, ctx) -> None:
        run_loader_thread(
            ctx,
            lambda load_library, address: primitives.rtl_create_user_thread(ctx.handle, load_library, address),
            "RtlCreateUserThread",
        )

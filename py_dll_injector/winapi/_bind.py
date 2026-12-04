"""Windows API 绑定：按名称解析、显式声明参数类型、统一捕获错误码。

三个设计要点（对应项目方案 4.1 与第 7 节）：

1. **不假定函数所在模块。** 部分 kernel32 导出是 API 集转发，有的函数只在 KernelBase 里
   （实测 ``SetProcessValidCallTargets`` 就只在 KernelBase），所以按候选模块顺序探测。
2. **打开 ``use_last_error=True``。** ctypes 默认不保存 GetLastError，会让错误码恒为 0；
   并且错误码必须在调用返回后立刻取，中间不能插入其它原生调用。
3. **参数类型全部显式声明。** 与指针宽度相关的量用 ``SIZE_T``，不能拿 ``DWORD`` 顶替
   （``WriteProcessMemory`` 的 ``lpNumberOfBytesWritten`` 就是 ``SIZE_T*``）。
"""

from __future__ import annotations

import ctypes
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

SIZE_T = ctypes.c_size_t
PVOID = ctypes.c_void_p

_POINTER_BITS = ctypes.sizeof(ctypes.c_void_p) * 8
INVALID_HANDLE_VALUE = (1 << _POINTER_BITS) - 1

#: 允许的成功判定方式
SUCCESS_KINDS = ("bool", "handle", "ntstatus", "dword", "pointer", "always")


class ApiUnavailable(RuntimeError):
    """所有候选模块里都找不到这个导出。"""

    def __init__(self, name: str, modules: Sequence[str], failures: Sequence[str]) -> None:
        self.name = name
        self.modules = tuple(modules)
        self.failures = tuple(failures)
        detail = ", ".join(f"{m}={r}" for m, r in zip(self.modules, self.failures)) or "未给出候选模块"
        super().__init__(f"找不到 API {name}（{detail}）")


def is_invalid_handle(value: Any) -> bool:
    """``(HANDLE)-1`` 在 ctypes 里是 2**位宽-1，不是 -1。"""
    if value is None:
        return True
    try:
        return int(value) in (0, INVALID_HANDLE_VALUE)
    except (TypeError, ValueError):
        return True


def is_success(kind: str, value: Any) -> bool:
    """按声明的方式判定一次调用是否成功。"""
    if kind == "bool":
        return bool(value)
    if kind == "handle":
        return not is_invalid_handle(value)
    if kind == "ntstatus":
        # NTSTATUS 用 ``c_long`` 接，负数就是错误状态；0 才是成功
        return value == 0
    if kind == "dword":
        # SuspendThread / ResumeThread 用 0xFFFFFFFF 表示失败
        return value != 0xFFFFFFFF
    if kind == "pointer":
        # 返回指针的接口（例如 GetSidSubAuthority）失败时给 NULL。
        # 注意不能走 int(value)：ctypes 的指针对象转 int 会抛 TypeError。
        return value is not None
    if kind == "always":
        return True
    raise ValueError(f"未知的成功判定方式: {kind}")


@dataclass(frozen=True)
class CallResult:
    """一次 API 调用的完整记录。"""

    api: str
    module: str
    ok: bool
    value: Any
    error: int
    duration_ms: float
    args: tuple = ()
    exception: str = ""

    @property
    def failed(self) -> bool:
        return not self.ok

    def summary(self) -> str:
        if self.exception:
            return f"{self.api} 调用异常：{self.exception}"
        if self.ok:
            return f"{self.api} 成功"
        return f"{self.api} 失败，错误码 {self.error} (0x{self.error:08X})"


_dll_cache: dict[str, Any] = {}


def _dll(name: str) -> Any:
    """加载并缓存一个系统模块的句柄。"""
    dll = _dll_cache.get(name)
    if dll is None:
        dll = ctypes.WinDLL(name, use_last_error=True)
        _dll_cache[name] = dll
    return dll


class Api:
    """一个 Windows API 的声明，首次使用时才解析。"""

    __slots__ = ("name", "restype", "argtypes", "modules", "kind", "_fn", "_module", "_failures")

    def __init__(
        self,
        name: str,
        restype: Any,
        argtypes: Sequence[Any],
        modules: Sequence[str] = ("kernel32",),
        kind: str = "bool",
    ) -> None:
        if kind not in SUCCESS_KINDS:
            raise ValueError(f"{name}: 未知的成功判定方式 {kind}")
        self.name = name
        self.restype = restype
        self.argtypes = tuple(argtypes)
        self.modules = tuple(modules)
        self.kind = kind
        self._fn: Any = None
        self._module = ""
        self._failures: tuple[str, ...] = ()

    def __repr__(self) -> str:
        where = self._module or "未解析"
        return f"<Api {self.name} ({where})>"

    def _resolve(self) -> None:
        failures = []
        for module in self.modules:
            try:
                fn = getattr(_dll(module), self.name)
            except (OSError, AttributeError) as exc:
                failures.append(type(exc).__name__)
                continue
            fn.restype = self.restype
            fn.argtypes = list(self.argtypes)
            self._fn = fn
            self._module = module
            self._failures = tuple(failures)
            return
        self._failures = tuple(failures)
        raise ApiUnavailable(self.name, self.modules, self._failures)

    @property
    def fn(self) -> Any:
        if self._fn is None:
            self._resolve()
        return self._fn

    @property
    def module(self) -> str:
        if self._fn is None and not self._failures and not self._module:
            try:
                self._resolve()
            except ApiUnavailable:
                return ""
        return self._module

    def available(self) -> bool:
        """这个接口在当前系统上能否解析到。"""
        if self._fn is None:
            try:
                self._resolve()
            except ApiUnavailable:
                return False
        return True

    def call(self, *args: Any, kind: str | None = None) -> CallResult:
        """调用一次并记录结果；不抛异常，失败信息都在返回值里。"""
        mode = kind or self.kind
        start = time.perf_counter()
        try:
            fn = self.fn
        except ApiUnavailable as exc:
            return CallResult(self.name, "", False, None, 0, _elapsed_ms(start), args, str(exc))
        ctypes.set_last_error(0)  # 先清零，避免把上一次的残留错误算到这次头上
        try:
            value = fn(*args)
        except (ctypes.ArgumentError, TypeError, OSError, ValueError) as exc:
            return CallResult(self.name, self._module, False, None, 0, _elapsed_ms(start), args,
                              f"{type(exc).__name__}: {exc}")
        error = ctypes.get_last_error()  # 必须紧跟调用
        return CallResult(self.name, self._module, is_success(mode, value), value, error, _elapsed_ms(start), args)


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000.0, 3)


def define(
    name: str,
    restype: Any,
    argtypes: Sequence[Any],
    modules: Sequence[str] = ("kernel32",),
    kind: str = "bool",
) -> Api:
    """声明一个 API。声明本身不触发模块加载。"""
    return Api(name, restype, argtypes, modules, kind)

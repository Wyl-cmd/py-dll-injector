"""Windows API 绑定层。

对外只暴露三样东西：``api``（声明表）、``define``（追加声明）、以及 ``ApiUnavailable``。
"""

from __future__ import annotations

from . import api
from ._bind import (
    INVALID_HANDLE_VALUE,
    PVOID,
    SIZE_T,
    Api,
    ApiUnavailable,
    CallResult,
    define,
    is_invalid_handle,
    is_success,
)
from ._errors import ErrorInfo, describe, format_code, normalize
from ._structs import ARCHITECTURES, MODULEENTRY32W, SYSTEM_INFO, TOKEN_ELEVATION

__all__ = [
    "ARCHITECTURES",
    "INVALID_HANDLE_VALUE",
    "MODULEENTRY32W",
    "PVOID",
    "SIZE_T",
    "SYSTEM_INFO",
    "TOKEN_ELEVATION",
    "Api",
    "ApiUnavailable",
    "CallResult",
    "ErrorInfo",
    "api",
    "define",
    "describe",
    "format_code",
    "is_invalid_handle",
    "is_success",
    "normalize",
]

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
from ._structs import (
    ARCHITECTURES,
    GUID,
    INTEGRITY_LEVELS,
    MEMORY_BASIC_INFORMATION,
    MODULEENTRY32W,
    PROCESS_INFORMATION,
    SECURITY_ATTRIBUTES,
    STARTUPINFOEXW,
    STARTUPINFOW,
    SYSTEM_INFO,
    THREADENTRY32,
    TOKEN_ELEVATION,
    TOKEN_MANDATORY_LABEL,
    WINTRUST_DATA,
    WINTRUST_FILE_INFO,
)

__all__ = [
    "ARCHITECTURES",
    "GUID",
    "INTEGRITY_LEVELS",
    "INVALID_HANDLE_VALUE",
    "MEMORY_BASIC_INFORMATION",
    "MODULEENTRY32W",
    "PROCESS_INFORMATION",
    "PVOID",
    "SECURITY_ATTRIBUTES",
    "SIZE_T",
    "STARTUPINFOEXW",
    "STARTUPINFOW",
    "SYSTEM_INFO",
    "THREADENTRY32",
    "TOKEN_ELEVATION",
    "TOKEN_MANDATORY_LABEL",
    "WINTRUST_DATA",
    "WINTRUST_FILE_INFO",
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

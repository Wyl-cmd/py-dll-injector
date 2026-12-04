"""py-dll-injector：可验证的 Windows DLL 注入内核。

阶段 0 提供地基：API 绑定层、结果模型、结构化日志、命令行骨架。
注入内核（``Injector``）在阶段 1 提供，届时在这里导出。
"""

from __future__ import annotations

from .log import Event, Logger, Severity
from .report import Failure, InjectionReport, Level, PreCheckReport, RecipeOption, Step

__version__ = "0.1.0"

__all__ = [
    "Event",
    "Failure",
    "InjectionReport",
    "Level",
    "Logger",
    "PreCheckReport",
    "RecipeOption",
    "Severity",
    "Step",
    "__version__",
]

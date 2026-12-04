"""配方注册表。导入这个包即完成注册。"""

from __future__ import annotations

from .apc import ApcInjection
from .base import (
    InjectionFailure,
    Recipe,
    RecipeContext,
    all_recipes,
    get,
    register,
)
from .classic import ClassicThread
from .hijack import ThreadHijack
from .hook import HookInjection
from .launch import EarlyBird, LaunchAndInject
from .loader_threads import NtCreateThread, RtlCreateUserThread
from .manual import ManualMap
from .native import NativeLoaderStub

__all__ = [
    "ApcInjection",
    "ClassicThread",
    "EarlyBird",
    "HookInjection",
    "LaunchAndInject",
    "ManualMap",
    "NativeLoaderStub",
    "NtCreateThread",
    "RtlCreateUserThread",
    "ThreadHijack",
    "InjectionFailure",
    "Recipe",
    "RecipeContext",
    "all_recipes",
    "get",
    "register",
]

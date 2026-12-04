"""配方注册表。导入这个包即完成注册。"""

from __future__ import annotations

from .base import (
    InjectionFailure,
    Recipe,
    RecipeContext,
    all_recipes,
    get,
    register,
)
from .classic import ClassicThread

__all__ = [
    "ClassicThread",
    "InjectionFailure",
    "Recipe",
    "RecipeContext",
    "all_recipes",
    "get",
    "register",
]

"""配方的基类、上下文与注册表。

一个配方 = 一段「把 DLL 送进目标并让它跑起来」的固定做法。配方只负责执行，
验证（L0/L1/L2/L3）、诊断、清理由流水线统一处理，这样加新配方不用重复写这些。
"""

from __future__ import annotations

from dataclasses import dataclass

from ..log import Logger
from ..pe import DllInfo
from ..primitives import Transaction
from ..report import InjectionReport
from ..target import TargetProfile


class InjectionFailure(Exception):
    """配方执行失败。``diagnose=True`` 表示值得用诊断桩问一次目标侧的真正错误码。"""

    def __init__(self, api: str, code: int = 0, detail: str = "", *, diagnose: bool = False) -> None:
        self.api = api
        self.code = code
        self.detail = detail
        self.diagnose = diagnose
        super().__init__(detail or f"{api} 失败")


@dataclass
class RecipeContext:
    """配方运行时的全部输入。"""

    profile: TargetProfile
    dll: DllInfo
    dll_path: str
    handle: int
    txn: Transaction
    logger: Logger
    timeout: float
    report: InjectionReport
    #: 由本工具启动时才有（R6 / R7 用它拿主线程与恢复能力）
    launch: object | None = None
    #: 挂起创建的进程里 kernel32 还没映射，只能用扫描到的 ntdll!LdrLoadDll
    ldr_load_dll: int = 0

    @property
    def bits(self) -> int:
        return self.profile.bits

    def dll_path_bytes(self) -> bytes:
        """目标侧的路径：UTF-16LE 加双字节终止符。

        必须用 W 版本接口配 UTF-16：用 UTF-8 加 LoadLibraryA 会让含中文的路径变成乱码。
        """
        return self.dll_path.encode("utf-16-le") + b"\x00\x00"


class Recipe:
    """配方基类。子类只需实现 ``run``，需要时覆盖 ``supports``。"""

    id: str = ""
    name: str = ""
    entry: str = ""
    transfer: str = ""
    timing: str = "运行中"
    traces: str = ""
    #: 只能由本工具启动目标时使用（R6 / R7）
    launch_only: bool = False
    #: 不经加载器（R10 / R11）：目标模块表里没有记录，落位核对方式不同
    no_loader: bool = False

    def supports(self, ctx: RecipeContext) -> tuple[bool, str]:
        """返回（是否可用, 原因）。不可用的原因会显示在预检里。"""
        return (True, "")

    def run(self, ctx: RecipeContext) -> None:
        raise NotImplementedError

    def describe(self) -> str:
        return f"{self.id} {self.name}"


_REGISTRY: dict[str, Recipe] = {}


def register(recipe: Recipe | type[Recipe]) -> Recipe:
    """注册一个配方。可以直接传类，也可以传实例。"""
    if isinstance(recipe, type):
        recipe = recipe()
    if not recipe.id:
        raise ValueError("配方缺少 id")
    if recipe.id in _REGISTRY:
        raise ValueError(f"配方 id 重复：{recipe.id}")
    _REGISTRY[recipe.id] = recipe
    return recipe


def get(recipe_id: str) -> Recipe | None:
    return _REGISTRY.get(recipe_id)


def all_recipes() -> list[Recipe]:
    return sorted(_REGISTRY.values(), key=lambda item: item.id)

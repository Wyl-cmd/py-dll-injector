"""自动推荐：按场景给配方排序，并给出理由（第 5.3 节）。

排序只决定「默认选谁」和列表里的展示顺序；能不能用仍由各配方的 ``supports`` 决定。
"""

from __future__ import annotations

from .report import RecipeOption

#: 目标已经在运行时的顺序：先稳、再兼容、最后是不新建线程与特殊条件的手法
ORDER_RUNNING = ("R1", "R2", "R3", "R4", "R5", "R9", "R8", "R10", "R11")
#: 由本工具启动时：先 R7（不依赖 APC 时机），再 R6（入口点之前）
ORDER_LAUNCH = ("R7", "R6")

REASONS = {
    "R1": "默认：最稳，需要目标允许新建远程线程",
    "R2": "R1 的兼容性备选（部分旧系统限制 CreateRemoteThread）",
    "R3": "另一个原生线程接口，兼容性备选",
    "R4": "不想在目标里留下新线程时用；会短暂挂起一个已有线程",
    "R5": "目标里有处于可警醒等待的线程时可用；不在目标里新建线程",
    "R6": "启动时注入，发生在入口点之前；只能由本工具启动目标",
    "R7": "启动时注入：挂起创建、加载后再恢复；只能由本工具启动目标",
    "R8": "目标有窗口线程、且 DLL 导出 PyInjector_HookProc 时可用",
    "R9": "走 LoadLibraryExW 的加载桩，线程起始地址不在 kernel32",
    "R10": "不经加载器的手动映射；目标模块表里没有记录",
    "R11": "反射式注入，需要 DLL 自带反射加载器",
}


def order(options: list[RecipeOption], launch: bool = False) -> list[RecipeOption]:
    """按场景排序；不在推荐表里的排在最后。"""
    sequence = ORDER_LAUNCH if launch else ORDER_RUNNING
    index = {recipe_id: position for position, recipe_id in enumerate(sequence)}
    return sorted(options, key=lambda option: (index.get(option.recipe_id, len(sequence)), option.recipe_id))


def reason(recipe_id: str) -> str:
    return REASONS.get(recipe_id, "")

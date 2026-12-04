"""注入结果模型。

两个核心约束（对应项目方案 6.3 节）：

1. **成功必须分级。** 只有达到 ``min_success_level`` 才算成功，默认要求 L1（模块确实落位），
   DLL 带 SDK 时要求 L2（Ping 握手通过）。线程创建成功不等于注入成功。
2. **失败必须可解释。** 失败时给出错误码、所在 API、可能原因与处置建议，而不是一句「失败」。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from .winapi._errors import ErrorInfo, describe, format_code

#: 各级验证的含义
LEVEL_TITLES = {
    -1: "未验证",
    0: "远程调用返回",
    1: "模块落位",
    2: "Ping 握手",
    3: "稳定观察",
}


class Level(IntEnum):
    """验证级别。数值可比较，越大越强。"""

    NONE = -1
    L0 = 0
    L1 = 1
    L2 = 2
    L3 = 3

    @property
    def title(self) -> str:
        return LEVEL_TITLES[int(self)]

    def __str__(self) -> str:
        if self is Level.NONE:
            return "未验证"
        return f"{self.name} {self.title}"


PASSED = "通过"
FAILED = "失败"
SKIPPED = "不适用"


@dataclass
class Step:
    """流水线里的一步：一次 API 调用或一段准备动作。"""

    name: str
    ok: bool
    api: str = ""
    module: str = ""
    error: int = 0
    detail: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"name": self.name, "ok": self.ok}
        if self.api:
            data["api"] = self.api
        if self.module:
            data["module"] = self.module
        if self.error:
            data["error"] = self.error
            data["error_hex"] = f"0x{self.error:08X}"
        if self.detail:
            data["detail"] = self.detail
        if self.duration_ms:
            data["duration_ms"] = self.duration_ms
        return data

    def render(self) -> str:
        mark = "ok" if self.ok else "!!"
        line = f"  [{mark:>2}] {self.name}"
        if self.duration_ms:
            line += f"  {self.duration_ms:.1f} ms"
        if not self.ok and self.error:
            line += f"  错误码 {format_code(self.error)}"
        if self.detail:
            line += f"  {self.detail}"
        return line


@dataclass
class Failure:
    """一次失败的结构化说明。"""

    api: str
    code: int = 0
    info: ErrorInfo | None = None
    detail: str = ""
    custom_cause: str = ""
    custom_action: str = ""

    @classmethod
    def from_code(cls, api: str, code: int, detail: str = "") -> Failure:
        return cls(api=api, code=code, info=describe(code), detail=detail)

    @classmethod
    def blocked(cls, reason: str, action: str = "", api: str = "预检") -> Failure:
        """没有错误码的失败：预检阻断、护栏拒绝、验证未达标。"""
        return cls(api=api, code=0, info=None, detail=reason, custom_cause=reason, custom_action=action)

    @property
    def cause(self) -> str:
        if self.custom_cause:
            return self.custom_cause
        return self.info.cause if self.info else "未收录的原因"

    @property
    def action(self) -> str:
        if self.custom_action:
            return self.custom_action
        return self.info.action if self.info else "查看日志后重试"

    def render(self) -> list[str]:
        head = f"  失败于 {self.api}"
        if self.code:
            head += f"，错误码 {format_code(self.code)}"
            if self.info:
                head += f"：{self.info.meaning}"
        lines = [head]
        if self.detail:
            lines.append(f"    详情 : {self.detail}")
        lines.append(f"    原因 : {self.cause}")
        lines.append(f"    处置 : {self.action}")
        return lines

    def to_dict(self) -> dict[str, Any]:
        return {
            "api": self.api,
            "code": self.code,
            "code_hex": f"0x{self.code:08X}" if self.code else "",
            "meaning": self.info.meaning if self.info else "",
            "cause": self.cause,
            "action": self.action,
            "detail": self.detail,
        }


@dataclass
class InjectionReport:
    """一次注入的完整结果。"""

    recipe: str = ""
    pid: int | None = None
    target: str = ""
    target_bits: int | None = None
    dll: str = ""
    dll_sha256: str = ""
    level: Level = Level.NONE
    min_success_level: Level = Level.L1
    module_base: int | None = None
    #: 加载线程的退出码（只有 32 位；成败不靠它判断，只在模块没落位时作为现场数据）
    exit_code: int | None = None
    validation: dict[str, str] = field(default_factory=dict)
    steps: list[Step] = field(default_factory=list)
    attempts: list[dict[str, Any]] = field(default_factory=list)
    failure: Failure | None = None
    warnings: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    recipe_id: str = ""

    @property
    def ok(self) -> bool:
        """成功 = 没有失败记录 + 达到最低验证级别。L0 永远不算成功。"""
        return (
            self.failure is None
            and self.level >= Level.L1
            and self.level >= self.min_success_level
        )

    def add_step(self, step: Step) -> Step:
        self.steps.append(step)
        return step

    def mark(self, level: Level, status: str) -> None:
        self.validation[level.name] = status
        if status == PASSED and level > self.level:
            self.level = level

    def fail(self, api: str, code: int = 0, detail: str = "") -> Failure:
        self.failure = Failure.from_code(api, code, detail)
        return self.failure

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "level": self.level.name if self.level is not Level.NONE else "NONE",
            "level_title": self.level.title,
            "min_success_level": self.min_success_level.name,
            "recipe": self.recipe,
            "recipe_id": self.recipe_id,
            "pid": self.pid,
            "target": self.target,
            "target_bits": self.target_bits,
            "dll": self.dll,
            "dll_sha256": self.dll_sha256,
            "module_base": self.module_base,
            "module_base_hex": f"0x{self.module_base:X}" if self.module_base else "",
            "exit_code": self.exit_code,
            "exit_code_hex": f"0x{self.exit_code:08X}" if self.exit_code is not None else "",
            "validation": self.validation,
            "steps": [s.to_dict() for s in self.steps],
            "attempts": self.attempts,
            "failure": self.failure.to_dict() if self.failure else None,
            "warnings": self.warnings,
            "elapsed_ms": self.elapsed_ms,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    def render(self) -> str:
        verdict = "成功" if self.ok else "失败"
        lines = [f"注入结果：{verdict}（{self.level}）"]
        if self.target:
            bits = f"{self.target_bits} 位" if self.target_bits else "位数未知"
            pid = f"pid {self.pid}" if self.pid else "pid 未知"
            lines.append(f"  目标 : {self.target} ({pid}, {bits})")
        if self.dll:
            digest = f"，sha256 {self.dll_sha256[:12]}…" if self.dll_sha256 else ""
            lines.append(f"  DLL  : {self.dll}{digest}")
        if self.recipe:
            lines.append(f"  配方 : {self.recipe}")
        if self.module_base:
            lines.append(f"  基址 : 0x{self.module_base:X}")
        lines.append(f"  耗时 : {self.elapsed_ms:.0f} ms")
        if self.validation:
            parts = [f"{name} {status}" for name, status in self.validation.items()]
            lines.append("  验证 : " + " / ".join(parts))
        for attempt in self.attempts:
            note = attempt.get("result", "")
            lines.append(f"  尝试 : {attempt.get('recipe', '?')} {note}".rstrip())
        if self.steps:
            lines.append("  步骤 :")
            lines.extend(step.render() for step in self.steps)
        if self.failure:
            lines.extend(self.failure.render())
        elif not self.ok:
            lines.append("  失败于验证阶段")
            lines.append(f"    原因 : 只达到 {self.level}，未达到要求的 {self.min_success_level}")
            lines.append("    处置 : 用 -v 查看每一步，或换一种配方")
        for warning in self.warnings:
            lines.append(f"  警告 : {warning}")
        return "\n".join(lines)


@dataclass
class RecipeOption:
    """预检给出的一个候选配方。"""

    recipe_id: str
    name: str
    usable: bool
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.recipe_id, "name": self.name, "usable": self.usable, "reason": self.reason}

    def render(self) -> str:
        mark = "可用" if self.usable else "不可用"
        return f"  [{mark}] {self.recipe_id} {self.name}" + (f"：{self.reason}" if self.reason else "")


@dataclass
class PreCheckReport:
    """预检结果：能不能继续、为什么不能、有哪些可选配方。不触碰目标。"""

    can_proceed: bool = True
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    recipes: list[RecipeOption] = field(default_factory=list)
    target: dict[str, Any] = field(default_factory=dict)
    dll: dict[str, Any] = field(default_factory=dict)

    def block(self, reason: str) -> None:
        self.blockers.append(reason)
        self.can_proceed = False

    def warn(self, reason: str) -> None:
        self.warnings.append(reason)

    def best_recipe(self) -> RecipeOption | None:
        for option in self.recipes:
            if option.usable:
                return option
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "can_proceed": self.can_proceed,
            "blockers": self.blockers,
            "warnings": self.warnings,
            "recipes": [r.to_dict() for r in self.recipes],
            "target": self.target,
            "dll": self.dll,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    def render(self) -> str:
        lines = [f"预检结果：{'可以注入' if self.can_proceed else '不能注入'}"]
        if self.target:
            bits = f"{self.target.get('bits', '?')} 位"
            lines.append(f"  目标 : {self.target.get('name', '?')} (pid {self.target.get('pid', '?')}, {bits})")
        if self.dll:
            lines.append(f"  DLL  : {self.dll.get('path', '?')}")
        if self.recipes:
            lines.append("  配方 :")
            lines.extend(option.render() for option in self.recipes)
        for blocker in self.blockers:
            lines.append(f"  阻断 : {blocker}")
        for warning in self.warnings:
            lines.append(f"  警告 : {warning}")
        return "\n".join(lines)

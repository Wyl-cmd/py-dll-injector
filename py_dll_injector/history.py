"""注入历史：一行一条 JSON，便于排查与重放。

放在 ``%APPDATA%\\py-dll-injector\\``；写失败只告警，不影响注入本身。
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

from .report import InjectionReport
from .textutil import columns, truncate

FILENAME = "history.jsonl"


def data_dir() -> str:
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "py-dll-injector")
    os.makedirs(path, exist_ok=True)
    return path


def history_path() -> str:
    return os.path.join(data_dir(), FILENAME)


def record(report: InjectionReport, *, action: str = "inject") -> dict[str, Any]:
    """追加一条记录，返回写进去的内容（写失败也返回）。"""
    entry = {
        "ts": round(time.time(), 3),
        "action": action,
        "ok": report.ok,
        "level": report.level.name,
        "recipe": report.recipe_id,
        "pid": report.pid,
        "target": report.target,
        "target_bits": report.target_bits,
        "dll": report.dll,
        "dll_sha256": report.dll_sha256,
        "module_base": report.module_base,
        "elapsed_ms": report.elapsed_ms,
        "failure": report.failure.to_dict() if report.failure else None,
        "warnings": report.warnings,
    }
    try:
        with open(history_path(), "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        entry["write_failed"] = True
    return entry


def recent(limit: int = 20) -> list[dict[str, Any]]:
    """最近若干条，最新的在前。"""
    path = history_path()
    if not os.path.isfile(path):
        return []
    entries: list[dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        return []
    return list(reversed(entries))[:limit]


def find(entry_id: str) -> dict[str, Any] | None:
    """按 DLL 路径或目标名找最近一条记录，供重放使用。"""
    wanted = entry_id.lower()
    for entry in recent(200):
        if wanted in str(entry.get("dll", "")).lower() or wanted == str(entry.get("target", "")).lower():
            return entry
    return None


def render(entries: list[dict[str, Any]]) -> str:
    if not entries:
        return "还没有注入记录"
    widths = [19, 5, 5, 5, 23, 23, 0]
    aligns = ["left", "left", "left", "left", "left", "left", "right"]
    lines = [columns(["时间", "结果", "级别", "配方", "目标", "DLL", "耗时"], widths, aligns)]
    for entry in entries:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(entry.get("ts", 0)))
        verdict = "成功" if entry.get("ok") else "失败"
        target = f"{entry.get('target', '')}({entry.get('pid', '')})"
        level = entry.get("level", "")
        lines.append(
            columns(
                [
                    stamp,
                    verdict,
                    "" if level == "NONE" else level,
                    entry.get("recipe") or "-",
                    truncate(target, 22),
                    truncate(os.path.basename(str(entry.get("dll", ""))), 22),
                    f"{entry.get('elapsed_ms', 0):.0f} ms",
                ],
                widths,
                aligns,
            )
        )
    return "\n".join(lines)

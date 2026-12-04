"""终端表格对齐：中文与全角字符占两个显示宽度，不能用字符数补齐。"""

from __future__ import annotations

import unicodedata


def display_width(text: str) -> int:
    width = 0
    for char in text:
        if unicodedata.combining(char):
            continue
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def pad(text: str, width: int, align: str = "left") -> str:
    gap = max(0, width - display_width(text))
    if align == "right":
        return " " * gap + text
    if align == "center":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


def truncate(text: str, width: int) -> str:
    """按显示宽度截断，超出时加省略号。"""
    if display_width(text) <= width:
        return text
    result = ""
    for char in text:
        if display_width(result + char) > width - 1:
            break
        result += char
    return result + "…"


def columns(values: list[str], widths: list[int], aligns: list[str] | None = None) -> str:
    """把一行的各列按显示宽度对齐；宽度为 0 的列不补空格。"""
    aligns = aligns or ["left"] * len(widths)
    parts = []
    for value, width, align in zip(values, widths, aligns):
        parts.append(pad(value, width, align) if width else value)
    return "  ".join(parts)

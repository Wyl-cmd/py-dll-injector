"""结构化日志。

一次注入的每一步都写成 ``Event``，由不同的 sink 分别送到控制台、文件或界面。
日志只负责记录，不做判断；判断结果放在 ``report`` 里。
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable


class Severity(IntEnum):
    """日志级别。与验证级别（``report.Level``）是两件事，不要混用。"""

    DEBUG = 10
    INFO = 20
    WARN = 30
    ERROR = 40

    @property
    def title(self) -> str:
        return _SEVERITY_TITLES[self]


_SEVERITY_TITLES = {
    Severity.DEBUG: "调试",
    Severity.INFO: "信息",
    Severity.WARN: "警告",
    Severity.ERROR: "错误",
}


@dataclass(frozen=True)
class Event:
    """一条日志。"""

    severity: Severity
    kind: str
    message: str
    fields: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": round(self.ts, 3),
            "severity": self.severity.name,
            "kind": self.kind,
            "message": self.message,
            "fields": self.fields,
        }

    def render(self) -> str:
        clock = time.strftime("%H:%M:%S", time.localtime(self.ts))
        head = f"{clock} {self.severity.name:<5} {self.kind:<12} {self.message}"
        if not self.fields:
            return head
        extra = " ".join(f"{k}={_short(v)}" for k, v in self.fields.items())
        return f"{head}  {extra}"


def _short(value: Any) -> str:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0xFF:
        return f"0x{value:X}"
    text = str(value)
    return text if len(text) <= 60 else text[:57] + "…"


Sink = Callable[[Event], None]


class ConsoleSink:
    """写到控制台；遇到编码不了的字符就替换，不让日志本身抛异常。"""

    def __init__(self, stream: Any = None, min_severity: Severity = Severity.INFO) -> None:
        self.stream = stream if stream is not None else sys.stderr
        self.min_severity = min_severity

    def __call__(self, event: Event) -> None:
        if event.severity < self.min_severity:
            return
        line = event.render() + "\n"
        try:
            self.stream.write(line)
        except UnicodeEncodeError:
            encoding = getattr(self.stream, "encoding", None) or "utf-8"
            self.stream.write(line.encode(encoding, "replace").decode(encoding))
        flush = getattr(self.stream, "flush", None)
        if flush is not None:
            flush()


class CollectSink:
    """把事件收在内存里，供测试与界面使用。"""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def __call__(self, event: Event) -> None:
        self.events.append(event)

    def messages(self, severity: Severity | None = None) -> list[str]:
        return [e.message for e in self.events if severity is None or e.severity == severity]

    def clear(self) -> None:
        self.events.clear()


class FileSink:
    """按 JSONL 追加写文件；写失败只报一次，不阻断注入。"""

    def __init__(self, path: str) -> None:
        self.path = path
        self._broken = False

    def __call__(self, event: Event) -> None:
        if self._broken:
            return
        try:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")
        except OSError:
            self._broken = True


class Logger:
    """把事件分发给若干个 sink。"""

    def __init__(
        self,
        sinks: Iterable[Sink] = (),
        min_severity: Severity = Severity.DEBUG,
    ) -> None:
        self.sinks: list[Sink] = list(sinks)
        self.min_severity = min_severity

    def add_sink(self, sink: Sink) -> None:
        self.sinks.append(sink)

    def log(self, severity: Severity, kind: str, message: str, **fields: Any) -> Event:
        event = Event(severity=severity, kind=kind, message=message, fields=dict(fields))
        if severity >= self.min_severity:
            for sink in self.sinks:
                sink(event)
        return event

    def debug(self, kind: str, message: str, **fields: Any) -> Event:
        return self.log(Severity.DEBUG, kind, message, **fields)

    def info(self, kind: str, message: str, **fields: Any) -> Event:
        return self.log(Severity.INFO, kind, message, **fields)

    def warn(self, kind: str, message: str, **fields: Any) -> Event:
        return self.log(Severity.WARN, kind, message, **fields)

    def error(self, kind: str, message: str, **fields: Any) -> Event:
        return self.log(Severity.ERROR, kind, message, **fields)

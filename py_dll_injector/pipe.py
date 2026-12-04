"""日志通道服务端（P13）与客户端探针。

SDK 里的 ``PyInjector_Log`` 往 ``\\\\.\\pipe\\py-dll-injector-<目标PID>`` 写一行 UTF-8；
这里创建这个命名管道并把收到的行交给回调。默认的安全描述符只允许当前用户访问，
不额外放宽（远程访问命名管道默认也是关闭的）。
"""

from __future__ import annotations

import ctypes
import threading
import time
from collections.abc import Callable
from ctypes import wintypes as wt

from .winapi import api

PIPE_ACCESS_INBOUND = 0x00000001
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
ERROR_PIPE_CONNECTED = 535


def pipe_name(pid: int) -> str:
    return f"\\\\.\\pipe\\py-dll-injector-{pid}"


class LogServer:
    """在后台线程里接收目标 DLL 的日志。``start()`` 之后 ``stop()`` 收尾。"""

    def __init__(self, pid: int, on_line: Callable[[str], None], name: str = "") -> None:
        self.pid = pid
        self.on_line = on_line
        self.name = name or pipe_name(pid)
        self._thread: threading.Thread | None = None
        self._handle: int | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.errors: list[str] = []
        self.connections = 0
        self.received_bytes = 0

    def start(self) -> LogServer:
        self._thread = threading.Thread(target=self._run, name="pyinjector-log", daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        self._poke()  # 让阻塞中的 ConnectNamedPipe / ReadFile 返回
        if self._thread is not None:
            self._thread.join(timeout)

    def _poke(self) -> None:
        """以客户端身份连一下管道并写一个换行，解除服务端的阻塞。"""
        result = api.CreateFileW.call(self.name, GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
        if not result.ok:
            return
        handle = int(result.value)
        written = wt.DWORD(0)
        api.WriteFile.call(handle, b"\n", 1, ctypes.byref(written), None)
        api.CloseHandle.call(handle)

    def _run(self) -> None:
        while not self._stop.is_set():
            created = api.CreateNamedPipeW.call(
                self.name,
                PIPE_ACCESS_INBOUND,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                None,
            )
            if not created.ok:
                self.errors.append(f"CreateNamedPipeW 失败：错误码 {created.error}")
                time.sleep(0.1)
                continue
            handle = int(created.value)
            with self._lock:
                self._handle = handle
            try:
                connected = api.ConnectNamedPipe.call(handle, None)
                if not connected.ok and connected.error != ERROR_PIPE_CONNECTED:
                    if self._stop.is_set():
                        break
                    continue
                if self._stop.is_set():
                    break
                self.connections += 1
                self._read_loop(handle)
            finally:
                with self._lock:
                    self._handle = None
                api.DisconnectNamedPipe.call(handle)
                api.CloseHandle.call(handle)
            if self._stop.is_set():
                break

    def _read_loop(self, handle: int) -> None:
        buffer = ctypes.create_string_buffer(4096)
        pending = b""
        while not self._stop.is_set():
            count = wt.DWORD(0)
            result = api.ReadFile.call(handle, buffer, len(buffer), ctypes.byref(count), None)
            if not result.ok:
                break
            if count.value:
                self.received_bytes += count.value
                pending += buffer.raw[: count.value]
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    self._emit(line)
        if pending:
            self._emit(pending)

    def _emit(self, raw: bytes) -> None:
        text = raw.decode("utf-8", "replace").rstrip("\r")
        if text:
            self.on_line(text)

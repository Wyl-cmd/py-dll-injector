"""启动自检：工具自身、操作系统、必需 API 是否就绪（项目方案 9 节）。

自检只读，不修改系统，也不触碰任何其它进程，可以在任何权限下运行。
``pyinjector doctor`` 直接打印这里的结果。
"""

from __future__ import annotations

import ctypes
import platform
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .winapi import ARCHITECTURES, SYSTEM_INFO, api
from .winapi._bind import Api, ApiUnavailable

#: 支持范围的下界：Windows 10 2004（项目方案 D2）
MIN_SUPPORTED_BUILD = 19041

#: 阶段 1 起就依赖的接口，缺任何一个都跑不起来
REQUIRED_APIS: dict[str, Api] = {
    "OpenProcess": api.OpenProcess,
    "CloseHandle": api.CloseHandle,
    "VirtualAllocEx": api.VirtualAllocEx,
    "VirtualFreeEx": api.VirtualFreeEx,
    "VirtualProtectEx": api.VirtualProtectEx,
    "WriteProcessMemory": api.WriteProcessMemory,
    "ReadProcessMemory": api.ReadProcessMemory,
    "CreateRemoteThread": api.CreateRemoteThread,
    "WaitForSingleObject": api.WaitForSingleObject,
    "GetExitCodeThread": api.GetExitCodeThread,
    "CreateToolhelp32Snapshot": api.CreateToolhelp32Snapshot,
    "Module32FirstW": api.Module32FirstW,
    "Module32NextW": api.Module32NextW,
    "QueryFullProcessImageNameW": api.QueryFullProcessImageNameW,
    "IsWow64Process2": api.IsWow64Process2,
    "GetProcessMitigationPolicy": api.GetProcessMitigationPolicy,
    "GetModuleHandleW": api.GetModuleHandleW,
    "GetProcAddress": api.GetProcAddress,
    "LoadLibraryW": api.LoadLibraryW,
    "FreeLibrary": api.FreeLibrary,
    "OpenProcessToken": api.OpenProcessToken,
    "GetTokenInformation": api.GetTokenInformation,
    "RtlNtStatusToDosError": api.RtlNtStatusToDosError,
}

#: 只有特定配方或后续阶段需要
OPTIONAL_APIS: dict[str, Api] = {
    "SuspendThread": api.SuspendThread,
    "ResumeThread": api.ResumeThread,
    "OpenThread": api.OpenThread,
    "GetThreadContext": api.GetThreadContext,
    "SetThreadContext": api.SetThreadContext,
    "NtQueryInformationProcess": api.NtQueryInformationProcess,
    "SetProcessValidCallTargets": api.SetProcessValidCallTargets,
}


@dataclass
class EnvironmentReport:
    """自检结果。"""

    tool_bits: int = 0
    python_version: str = ""
    os_name: str = ""
    os_build: int = 0
    native_arch: str = ""
    admin: bool = False
    session_id: int = -1
    resolved: dict[str, str] = field(default_factory=dict)
    missing_required: list[str] = field(default_factory=list)
    missing_optional: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def can_run(self) -> bool:
        return not self.missing_required

    def to_dict(self) -> dict[str, Any]:
        return {
            "can_run": self.can_run,
            "tool_bits": self.tool_bits,
            "python_version": self.python_version,
            "os_name": self.os_name,
            "os_build": self.os_build,
            "native_arch": self.native_arch,
            "admin": self.admin,
            "session_id": self.session_id,
            "resolved": self.resolved,
            "missing_required": self.missing_required,
            "missing_optional": self.missing_optional,
            "warnings": self.warnings,
        }

    def render(self, verbose: bool = False) -> str:
        verdict = "可以运行" if self.can_run else "缺少必需的接口，无法运行"
        lines = [f"环境自检：{verdict}"]
        lines.append(f"  工具    : {self.tool_bits} 位，Python {self.python_version}")
        lines.append(f"  系统    : {self.os_name}（build {self.os_build}），本机架构 {self.native_arch}")
        lines.append(f"  权限    : {'管理员' if self.admin else '非管理员'}，会话 {self.session_id}")
        lines.append(f"  必需接口: 已解析 {len(self.resolved)} 项，缺失 {len(self.missing_required)} 项")
        if verbose and self.resolved:
            for name, module in sorted(self.resolved.items()):
                lines.append(f"    {name} -> {module}")
        elif self.resolved:
            counts = Counter(self.resolved.values())
            summary = "，".join(f"{module} {count} 项" for module, count in counts.most_common())
            lines.append(f"    {summary}（加 -v 查看明细）")
        for name in self.missing_required:
            lines.append(f"  缺失    : {name}（必需）")
        for name in self.missing_optional:
            lines.append(f"  缺失    : {name}（可选，相关配方不可用）")
        for warning in self.warnings:
            lines.append(f"  警告    : {warning}")
        return "\n".join(lines)


def collect() -> EnvironmentReport:
    """收集当前环境信息。"""
    report = EnvironmentReport(
        tool_bits=64 if sys.maxsize > 2**32 else 32,
        python_version=platform.python_version(),
        os_name="Windows",
        admin=_is_admin(),
        session_id=_session_id(),
    )

    version = sys.getwindowsversion()
    report.os_build = int(getattr(version, "build", 0))
    report.os_name = f"Windows {version.major}.{version.minor}"
    report.native_arch = _native_arch()

    for name, decl in REQUIRED_APIS.items():
        module = _module_of(decl)
        if module:
            report.resolved[name] = module
        else:
            report.missing_required.append(name)
    for name, decl in OPTIONAL_APIS.items():
        module = _module_of(decl)
        if module:
            report.resolved[name] = module
        else:
            report.missing_optional.append(name)

    if not report.admin:
        report.warnings.append("非管理员：无法注入完整性级别更高的进程，必要时请以管理员身份重启")
    if report.tool_bits == 32:
        report.warnings.append("这是 32 位构建，只能注入 32 位目标；注入 64 位目标请改用 x64 构建")
    if report.native_arch == "ARM64":
        report.warnings.append("本机是 ARM64，本工具只支持 x64 与 x86 目标")
    if report.os_build and report.os_build < MIN_SUPPORTED_BUILD:
        report.warnings.append(
            f"系统 build {report.os_build} 低于支持下界 {MIN_SUPPORTED_BUILD}，部分接口可能不存在"
        )
    return report


def _module_of(decl: Api) -> str:
    try:
        decl.fn
    except ApiUnavailable:
        return ""
    return decl.module


def _is_admin() -> bool:
    result = api.IsUserAnAdmin.call()
    return bool(result.ok and result.value)


def _session_id() -> int:
    session = ctypes.c_ulong(0)
    result = api.ProcessIdToSessionId.call(api.GetCurrentProcessId.fn(), ctypes.byref(session))
    return int(session.value) if result.ok else -1


def _native_arch() -> str:
    buffer = SYSTEM_INFO()
    api.GetNativeSystemInfo.call(ctypes.byref(buffer))
    return ARCHITECTURES.get(int(buffer.wProcessorArchitecture), f"未知({buffer.wProcessorArchitecture})")

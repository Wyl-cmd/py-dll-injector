"""护栏（项目方案 6.5 节，硬约束）。

分三档：硬拒绝不可覆盖、警告需输入进程名确认、始终执行的检查。
这里只做判断，不弹窗也不读输入；交互由外壳（CLI / GUI）负责。
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from .target import TargetProfile

DENY = "deny"
WARN = "warn"
ALLOW = "allow"

#: 系统关键进程：注入会影响系统稳定性，甚至直接蓝屏
HARD_DENY_NAMES = frozenset(
    name.lower()
    for name in (
        "System",
        "Registry",
        "MemCompression",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "logonui.exe",
        "fontdrvhost.exe",
        "spoolsv.exe",
    )
)

#: 已知安全软件：对它们注入会被当成攻击行为
SECURITY_PRODUCT_NAMES = frozenset(
    name.lower()
    for name in (
        "MsMpEng.exe",
        "MpDefenderCoreService.exe",
        "NisSrv.exe",
        "MsSense.exe",
        "SecurityHealthService.exe",
        "SecurityHealthSystray.exe",
        "avp.exe",
        "avpui.exe",
        "kavfs.exe",
        "ekrn.exe",
        "egui.exe",
        "hipsmain.exe",
        "360tray.exe",
        "360safe.exe",
        "zhudongfangyu.exe",
        "qqpctray.exe",
        "qqpcrtp.exe",
        "kxetray.exe",
        "kxescore.exe",
        "usysdiag.exe",
        "wsctrl.exe",
        "sgtool.exe",
        "ccsvchst.exe",
        "mcshield.exe",
        "savservice.exe",
        "bdagent.exe",
        "vsserv.exe",
        "rtvscan.exe",
    )
)

#: 桌面外壳与系统辅助进程：注入可能让用户桌面卡住，要求确认
WARN_NAMES = frozenset(
    name.lower()
    for name in (
        "explorer.exe",
        "dwm.exe",
        "ctfmon.exe",
        "sihost.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "startmenuexperiencehost.exe",
        "searchhost.exe",
        "shellexperiencehost.exe",
        "textinputhost.exe",
        "applicationframehost.exe",
    )
)


@dataclass(frozen=True)
class GuardVerdict:
    level: str
    reason: str = ""

    @property
    def denied(self) -> bool:
        return self.level == DENY

    @property
    def needs_confirmation(self) -> bool:
        return self.level == WARN

    def to_dict(self) -> dict[str, str]:
        return {"level": self.level, "reason": self.reason}


def check_profile(profile: TargetProfile) -> GuardVerdict:
    """按目标画像判断能不能注入。"""
    name = (profile.name or "").lower()

    if profile.pid in (0, 4):
        return GuardVerdict(DENY, "这是系统内核进程，不支持注入")
    if profile.pid == os.getpid():
        return GuardVerdict(DENY, "目标是本工具自己，拒绝注入")
    if name in HARD_DENY_NAMES:
        return GuardVerdict(DENY, f"{profile.name} 是系统关键进程，注入可能导致系统崩溃或蓝屏")
    if name in SECURITY_PRODUCT_NAMES:
        return GuardVerdict(DENY, f"{profile.name} 是安全软件进程，拒绝注入")
    if profile.protected:
        return GuardVerdict(DENY, "目标是受保护进程（PPL），本工具不支持")

    if name in WARN_NAMES:
        return GuardVerdict(WARN, f"{profile.name} 是桌面外壳或系统辅助进程，注入可能导致界面异常")
    if not profile.query_ok:
        return GuardVerdict(WARN, f"无法完整读取目标信息（错误码 {profile.query_error}），注入可能失败")
    return GuardVerdict(ALLOW)


def deny_list_text() -> str:
    """给文档和报错用的硬拒绝清单。"""
    return "、".join(sorted(HARD_DENY_NAMES | SECURITY_PRODUCT_NAMES))

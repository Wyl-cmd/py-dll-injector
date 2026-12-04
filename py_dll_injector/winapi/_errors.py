"""错误码翻译：把「现象」补成「原因 + 处置」，供报告与决策树使用（项目方案 6.6 节）。

纯数据 + 纯函数，不调用任何原生接口，便于单元测试。
表中带「实测」的条目是在验证环境里实际观察到的结论，不要凭印象改写。
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ErrorInfo:
    """一个错误码的完整解释。"""

    code: int
    meaning: str
    cause: str
    action: str

    @property
    def is_ntstatus(self) -> bool:
        return self.code >= 0x80000000

    def text(self) -> str:
        return f"错误码 {self.code} (0x{self.code:08X})：{self.meaning}"


#: 常见 Win32 错误码
_WIN32: dict[int, tuple[str, str, str]] = {
    5: (
        "拒绝访问",
        "目标完整性级别更高、本工具未提权、目标是受保护进程，或被安全软件拦截",
        "以管理员身份重启本工具；受保护进程（PPL）不支持注入",
    ),
    6: ("句柄无效", "句柄已关闭或从未成功获得", "检查句柄生命周期，避免重复关闭或使用已失效的句柄"),
    8: (
        "内存不足 / 会话限制",
        "旧系统上跨会话创建远程线程会被拒绝（Session 0 限制）",
        "改用 NtCreateThreadEx 或 RtlCreateUserThread（配方 R2、R3）",
    ),
    32: ("文件被占用", "DLL 或依赖被其它进程独占打开", "关闭占用该文件的程序后重试"),
    87: (
        "参数错误",
        "目标进程已退出导致 PID 被复用，或参数类型/宽度不对",
        "重新选择目标；检查 SIZE_T 与 DWORD 是否用错",
    ),
    126: (
        "找不到模块",
        "DLL 的某个依赖在目标的搜索路径里找不到",
        "用依赖检查定位缺失模块，注意 System32 与 SysWOW64 的区别",
    ),
    127: ("找不到过程", "依赖 DLL 存在但缺少所需导出", "确认依赖 DLL 的版本是否匹配"),
    183: (
        "对象已存在",
        "该 DLL 已在目标中加载，LoadLibrary 只会增加引用计数（实测：DllMain 不会再次执行）",
        "先卸载再重注，或直接远程调用它的导出函数",
    ),
    193: (
        "不是有效的映像",
        "位数不符（例如 32 位 DLL 注入 64 位进程），或文件不是合法 PE",
        "用 PE 预检确认 Machine 字段与目标位数一致",
    ),
    258: (
        "等待超时",
        "远程线程未在超时内结束，DllMain 可能在做重活或卡在加载器锁上",
        "缩短 DllMain 的工作量，把重活放到导出函数里；不要强行 TerminateThread",
    ),
    267: ("目录无效", "DLL 路径无效", "检查路径是否存在、是否是目录"),
    299: (
        "只读取/写入了一部分",
        "读写跨过了不可访问的内存区域，或跨位数时用了错误宽度的地址",
        "检查长度与地址；跨位数时目标侧地址必须是 32 位",
    ),
    577: (
        "映像哈希无效",
        "目标开启了「仅允许微软签名镜像」，或 DLL 签名无效/已被修改（实测：目标侧 LoadLibrary 返回的错误码就是 577）",
        "按项目方案 1.2 不规避该策略；改用微软签名 DLL，或放弃这个目标",
    ),
    998: ("内存访问无效", "目标内的地址不可读或不可写", "确认地址确实属于目标进程"),
    1168: ("找不到元素", "目标里没有预期对象（线程、模块、导出）", "重新枚举后再试，或换一种执行转移方式"),
    1450: ("系统资源不足", "句柄或内存耗尽", "关闭占用资源的程序后重试"),
    1455: ("页面文件不足", "目标的内存压力过大", "检查目标的提交内存使用情况"),
    1651: (
        "动态代码被禁止",
        "目标进程开启了 ACG（禁止动态代码），进程自身申请可执行内存被拒绝（实测：外部进程对它申请 RWX 不受限制）",
        "加载器类配方不受影响；需要写入桩的配方在该目标上不可用",
    ),
}

#: 常见 NTSTATUS
_NTSTATUS: dict[int, tuple[str, str, str]] = {
    0xC0000005: (
        "访问违例",
        "目标内的桩或 DLL 访问了非法地址（实测：异常只终结该线程，目标进程仍存活）",
        "确认指针宽度与调用约定；DLL 的 DllMain 不要做重活",
    ),
    0xC000001D: ("非法指令", "执行到不支持的指令，或跳到了错误地址", "确认指令集与目标架构"),
    0xC0000022: ("拒绝访问", "目标内的操作被拒绝", "检查目标侧权限与策略"),
    0xC000009A: ("资源不足", "目标内部分配失败", "检查目标内存压力"),
    0xC00000BB: ("不支持", "目标或系统不支持该操作", "改用其它配方"),
    0xC0000135: ("找不到 DLL", "DLL 或其依赖在目标里加载失败", "用依赖检查定位缺失模块"),
    0xC0000142: ("DLL 初始化失败", "DllMain 返回 FALSE，或某个依赖初始化失败", "检查 DllMain 逻辑与依赖"),
    0xC0000421: ("动态代码被禁止", "目标开启了 ACG", "加载器类配方不受影响；含桩的配方不可用"),
}

_UNKNOWN = ("未知错误", "该错误码没有收录", "用 -v 查看每次 API 调用，或搜索该错误码")


def normalize(code: Any) -> int:
    """把可能为负的 NTSTATUS 或 ctypes 值统一成 32 位无符号整数。"""
    try:
        return int(code) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return 0


def describe(code: Any) -> ErrorInfo:
    """取一个错误码的解释；未收录时退回系统文本 + 通用建议。"""
    value = normalize(code)
    if value in _NTSTATUS:
        meaning, cause, action = _NTSTATUS[value]
        return ErrorInfo(value, meaning, cause, action)
    if value in _WIN32:
        meaning, cause, action = _WIN32[value]
        return ErrorInfo(value, meaning, cause, action)
    meaning = _system_text(value)
    _, cause, action = _UNKNOWN
    return ErrorInfo(value, meaning, cause, action)


def _system_text(value: int) -> str:
    if value >= 0x80000000:
        return "未收录的 NTSTATUS"
    try:
        text = ctypes.FormatError(value).strip()
    except (OSError, ValueError):
        text = ""
    return text or "系统未提供描述"


def format_code(code: Any) -> str:
    """把错误码格式化成 ``5 (0x00000005)``。"""
    value = normalize(code)
    return f"{value} (0x{value:08X})"

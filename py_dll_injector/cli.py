"""命令行入口。

阶段 0 只实现 ``doctor``；其余子命令的参数表先固定下来（它们是项目方案 4.4 节的契约），
执行时明确告知属于哪个阶段，避免出现「命令存在但行为不对」的情况。
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from . import __version__
from .environment import collect

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_NOT_IMPLEMENTED = 3

#: 每个子命令计划在哪个阶段实现
STAGE_OF = {
    "list": 1,
    "inspect": 1,
    "check": 1,
    "inject": 1,
    "eject": 1,
    "history": 1,
    "launch": 2,
    "call": 4,
    "log": 4,
    "watch": 4,
    "gui": 6,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyinjector",
        description="Windows DLL 注入工具：可验证的注入内核、多种注入手法、调试套件",
        epilog="目标统一写法：给 PID，或用 --name 指定进程名。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="命令")

    doctor_parser = subparsers.add_parser("doctor", help="自检：位数、权限、系统版本、必需接口")
    doctor_parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    doctor_parser.add_argument("-v", "--verbose", action="store_true", help="列出每个接口解析到的模块")

    list_parser = subparsers.add_parser("list", help="列出进程（含位数、路径、可注入性）")
    list_parser.add_argument("--search", default="", help="按 PID、名称或路径过滤")
    list_parser.add_argument("--limit", type=int, default=0, help="最多显示多少条")

    inspect_parser = subparsers.add_parser("inspect", help="显示目标画像")
    _add_target(inspect_parser)

    check_parser = subparsers.add_parser("check", help="预检：不触碰目标，只判断可行性")
    _add_target(check_parser)
    check_parser.add_argument("--dll", required=True, help="要注入的 DLL")

    inject_parser = subparsers.add_parser("inject", help="执行注入")
    _add_target(inject_parser)
    inject_parser.add_argument("--dll", required=True, help="要注入的 DLL")
    inject_parser.add_argument("--method", default="auto", help="配方 ID，或 auto 自动选择")
    inject_parser.add_argument("--timeout", type=float, default=10.0, help="单步等待上限（秒）")
    inject_parser.add_argument("--settle", type=float, default=3.0, help="L3 稳定观察时长（秒）")
    inject_parser.add_argument("--cascade", action="store_true", help="失败时按推荐顺序换下一种配方")
    _add_output_flags(inject_parser)

    eject_parser = subparsers.add_parser("eject", help="卸载已注入的 DLL")
    _add_target(eject_parser)
    eject_parser.add_argument("--dll", required=True, help="要卸载的 DLL")

    launch_parser = subparsers.add_parser("launch", help="启动目标并按需注入")
    launch_parser.add_argument("exe", help="可执行文件")
    launch_parser.add_argument("--args", default="", help="传给目标的命令行参数")
    launch_parser.add_argument("--suspended", action="store_true", help="挂起创建，注入后再恢复")
    launch_parser.add_argument("--mitigation", action="append", default=[], help="创建时施加的缓解策略")
    launch_parser.add_argument("--dll", default="", help="启动后要注入的 DLL")
    launch_parser.add_argument("--method", default="auto", help="配方 ID，或 auto")
    _add_output_flags(launch_parser)

    call_parser = subparsers.add_parser("call", help="远程调用目标内 DLL 的导出函数")
    _add_target(call_parser)
    call_parser.add_argument("--dll", required=True, help="已加载的 DLL")
    call_parser.add_argument("--export", required=True, help="导出函数名")
    call_parser.add_argument("--args", default="", help="逗号分隔的参数")
    _add_output_flags(call_parser)

    log_parser = subparsers.add_parser("log", help="跟踪 DLL 的日志通道")
    _add_target(log_parser)

    watch_parser = subparsers.add_parser("watch", help="等待进程出现后自动注入")
    watch_parser.add_argument("--name", required=True, help="进程名")
    watch_parser.add_argument("--dll", required=True, help="要注入的 DLL")
    watch_parser.add_argument("--timeout", type=float, default=0.0, help="等待上限（秒），0 表示不限")

    history_parser = subparsers.add_parser("history", help="查看或重放注入历史")
    history_parser.add_argument("--replay", default="", help="要重放的记录 ID")
    history_parser.add_argument("--limit", type=int, default=20, help="显示条数")

    gui_parser = subparsers.add_parser("gui", help="打开图形界面")
    gui_parser.add_argument("--pid", type=int, default=0, help="启动后预选的目标")

    return parser


def _add_target(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", nargs="?", default="", help="目标 PID")
    parser.add_argument("--name", default="", help="用进程名代替 PID")


def _add_output_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    parser.add_argument("-v", "--verbose", action="store_true", help="打印每一次 API 调用")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_OK

    if args.command == "doctor":
        return _cmd_doctor(args)

    stage = STAGE_OF.get(args.command, 0)
    _emit(f"命令 {args.command} 属于阶段 {stage}，尚未实现。进度见 项目方案.md 第 11 节。", sys.stderr)
    return EXIT_NOT_IMPLEMENTED


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = collect()
    if args.json:
        _emit(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        _emit(report.render(verbose=args.verbose))
    return EXIT_OK if report.can_run else EXIT_FAIL


def _emit(text: str, stream: Any = None) -> None:
    """写一行文本；控制台编码不支持时退化为替换，不让输出本身失败。"""
    out = stream if stream is not None else sys.stdout
    line = text + "\n"
    try:
        out.write(line)
    except UnicodeEncodeError:
        encoding = getattr(out, "encoding", None) or "utf-8"
        out.write(line.encode(encoding, "replace").decode(encoding))
    flush = getattr(out, "flush", None)
    if flush is not None:
        flush()

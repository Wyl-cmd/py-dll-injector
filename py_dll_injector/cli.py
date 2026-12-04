"""命令行入口。"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from typing import Any

from . import __version__, guard, history, launcher, pipe, pipeline, remote, target
from .environment import collect
from .log import ConsoleSink, Logger, Severity
from .pipeline import InjectionRequest
from .primitives import PrimitiveError
from .report import InjectionReport, PreCheckReport
from .target import TargetError
from .textutil import columns, pad, truncate

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_NOT_IMPLEMENTED = 3

#: 还没实现的子命令及其所属阶段（现在全部命令都已实现）
STAGE_OF: dict[str, int] = {}


class UsageError(RuntimeError):
    """命令行用法问题（不是执行失败）。"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyinjector",
        description="Windows DLL 注入工具：可验证的注入内核、多种注入手法、调试套件",
        epilog="目标统一写法：给 PID，或用 --name 指定进程名。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="命令")

    doctor = subparsers.add_parser("doctor", help="自检：位数、权限、系统版本、必需接口")
    doctor.add_argument("--json", action="store_true", help="以 JSON 输出")
    doctor.add_argument("-v", "--verbose", action="store_true", help="列出每个接口解析到的模块")

    listing = subparsers.add_parser("list", help="列出进程（含位数、路径、可注入性）")
    listing.add_argument("--search", default="", help="按 PID、名称或路径过滤")
    listing.add_argument("--limit", type=int, default=0, help="最多显示多少条")
    _add_output_flags(listing)

    inspect = subparsers.add_parser("inspect", help="显示目标画像")
    _add_target(inspect)
    _add_output_flags(inspect)

    check = subparsers.add_parser("check", help="预检：不触碰目标，只判断可行性")
    _add_target(check)
    check.add_argument("--dll", required=True, help="要注入的 DLL")
    _add_output_flags(check)

    inject = subparsers.add_parser("inject", help="执行注入")
    _add_target(inject)
    inject.add_argument("--dll", required=True, help="要注入的 DLL")
    inject.add_argument("--method", default="auto", help="配方 ID（如 R1），或 auto 自动选择")
    inject.add_argument("--timeout", type=float, default=10.0, help="单步等待上限（秒）")
    inject.add_argument("--settle", type=float, default=3.0, help="L3 稳定观察时长（秒）")
    inject.add_argument("--confirm", default="", help="警告级护栏（桌面外壳进程）需要输入目标进程名")
    _add_output_flags(inject)

    eject = subparsers.add_parser("eject", help="卸载已注入的 DLL")
    _add_target(eject)
    eject.add_argument("--dll", required=True, help="要卸载的 DLL")
    eject.add_argument("--timeout", type=float, default=10.0, help="等待上限（秒）")
    _add_output_flags(eject)

    records = subparsers.add_parser("history", help="查看注入历史")
    records.add_argument("--replay", default="", help="要重放的记录（DLL 路径或目标名）")
    records.add_argument("--limit", type=int, default=20, help="显示条数")
    _add_output_flags(records)

    launch = subparsers.add_parser("launch", help="启动目标并按需注入")
    launch.add_argument("exe", help="可执行文件")
    launch.add_argument("--args", default="", help="传给目标的命令行参数")
    launch.add_argument("--suspended", action="store_true", help="挂起创建，注入后再恢复")
    launch.add_argument(
        "--mitigation",
        action="append",
        default=[],
        help="创建时施加的缓解策略，可重复或逗号分隔：" + "、".join(launcher.MITIGATIONS),
    )
    launch.add_argument("--dll", default="", help="启动后要注入的 DLL")
    launch.add_argument("--method", default="auto", help="配方 ID，或 auto")
    launch.add_argument("--timeout", type=float, default=10.0, help="单步等待上限（秒）")
    launch.add_argument("--settle", type=float, default=1.0, help="L3 稳定观察时长（秒）")
    _add_output_flags(launch)

    call = subparsers.add_parser("call", help="远程调用目标内 DLL 的导出函数")
    _add_target(call)
    call.add_argument("--dll", required=True, help="已加载的 DLL")
    call.add_argument("--export", required=True, help="导出函数名")
    call.add_argument("--args", default="", help="逗号分隔的参数：整数、s:UTF-16 字符串、a:ANSI 字符串")
    call.add_argument("--timeout", type=float, default=5.0, help="等待上限（秒）")
    call.add_argument("--stdcall", action="store_true", help="x86 上按 stdcall 调用（默认 cdecl）")
    _add_output_flags(call)

    log = subparsers.add_parser("log", help="跟踪 DLL 的日志通道")
    _add_target(log)
    log.add_argument("--timeout", type=float, default=0.0, help="跟踪时长（秒），0 表示一直跟踪")

    watch = subparsers.add_parser("watch", help="等待进程出现后自动注入")
    watch.add_argument("--name", required=True, help="进程名")
    watch.add_argument("--dll", required=True, help="要注入的 DLL")
    watch.add_argument("--method", default="auto", help="配方 ID，或 auto")
    watch.add_argument("--timeout", type=float, default=0.0, help="等待上限（秒），0 表示不限")
    watch.add_argument("--settle", type=float, default=1.0, help="L3 稳定观察时长（秒）")
    _add_output_flags(watch)

    gui = subparsers.add_parser("gui", help="打开图形界面")
    gui.add_argument("--pid", type=int, default=0, help="启动后预选的目标")

    return parser


def _add_target(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", nargs="?", default="", help="目标 PID")
    parser.add_argument("--name", default="", help="用进程名代替 PID")


def _add_output_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    parser.add_argument("-v", "--verbose", action="store_true", help="打印每一次 API 调用")


def _harden_streams() -> None:
    """标准输出/错误遇到编不了的字符时替换，而不是抛异常。

    输出重定向到管道或文件时，Python 按系统代码页编码；在英文系统上（cp1252）
    中文全部编不了，帮助信息这类不经过 _emit 的输出会直接崩溃。
    真正的控制台走宽字符接口，不受影响。
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):
            # 流被别的对象接管、不允许改错误处理时保持原样；_emit 和日志各自还有兜底
            pass


def main(argv: Sequence[str] | None = None) -> int:
    _harden_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_OK

    handler = _HANDLERS.get(args.command)
    if handler is None:
        stage = STAGE_OF.get(args.command, 0)
        _emit(f"命令 {args.command} 属于阶段 {stage}，尚未实现。进度见 项目方案.md 第 11 节。", sys.stderr)
        return EXIT_NOT_IMPLEMENTED

    try:
        return handler(args)
    except UsageError as exc:
        _emit(f"用法错误：{exc}", sys.stderr)
        return EXIT_USAGE


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = collect()
    if args.json:
        _emit(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        _emit(report.render(verbose=args.verbose))
    return EXIT_OK if report.can_run else EXIT_FAIL


def _cmd_list(args: argparse.Namespace) -> int:
    names, pids = [], []
    if args.search:
        if args.search.isdigit():
            pids.append(int(args.search))
        else:
            names.append(args.search)
    rows = target.list_processes(names, pids)
    if args.limit:
        rows = rows[: args.limit]
    if args.json:
        _emit(json.dumps([row.to_dict() for row in rows], ensure_ascii=False, indent=2))
        return EXIT_OK
    _emit(_render_rows(rows))
    return EXIT_OK


def _render_rows(rows: list[target.ProcessRow]) -> str:
    if not rows:
        return "没有匹配的进程"
    widths = [7, 4, 5, 26, 14, 0]
    aligns = ["right", "left", "left", "left", "left", "left"]
    lines = [columns(["PID", "位数", "会话", "名称", "说明", "路径"], widths, aligns)]
    for row in rows:
        lines.append(
            columns(
                [
                    str(row.pid),
                    str(row.bits) if row.bits else "?",
                    str(row.session_id),
                    truncate(row.name, 25),
                    truncate(row.note, 13),
                    row.image_path,
                ],
                widths,
                aligns,
            )
        )
    lines.append(f"共 {len(rows)} 个进程")
    return "\n".join(lines)


def _cmd_inspect(args: argparse.Namespace) -> int:
    pid = _resolve_target(args)
    try:
        profile = pipeline.describe_target(pid)
    except TargetError as exc:
        raise UsageError(str(exc)) from exc
    data = profile.to_dict()
    data["guard"] = guard.check_profile(profile).to_dict()
    data["module_list"] = [module.to_dict() for module in profile.modules]
    if args.json:
        _emit(json.dumps(data, ensure_ascii=False, indent=2))
        return EXIT_OK
    _emit(_render_profile(profile, data["guard"]))
    return EXIT_OK


def _render_profile(profile: target.TargetProfile, verdict: dict[str, str]) -> str:
    guard_titles = {guard.ALLOW: "允许", guard.WARN: "需要确认", guard.DENY: "拒绝"}
    lines = [f"目标：{profile.name}（pid {profile.pid}）"]
    lines.append(f"  路径    : {profile.image_path}")
    lines.append(f"  位数    : {profile.bits or '未知'}")
    lines.append(f"  会话/用户: {profile.session_id} / {profile.user or '未知'}")
    lines.append(f"  完整性  : {profile.integrity}{'（已提权）' if profile.elevated else ''}")
    lines.append(f"  受保护  : {'是' if profile.protected else '否'}")
    lines.append(f"  缓解策略: {profile.policy_text()}")
    level = guard_titles.get(verdict.get("level", ""), verdict.get("level", ""))
    reason = f"（{verdict['reason']}）" if verdict.get("reason") else ""
    lines.append(f"  护栏    : {level}{reason}")
    lines.append(f"  已加载  : {len(profile.modules)} 个模块")
    for module in profile.modules[:40]:
        lines.append(f"    0x{module.base:X}  {pad(module.name, 28)}{module.path}")
    if len(profile.modules) > 40:
        lines.append(f"    ……另有 {len(profile.modules) - 40} 个")
    return "\n".join(lines)


def _cmd_check(args: argparse.Namespace) -> int:
    pid = _resolve_target(args)
    report = pipeline.precheck(pid, args.dll)
    return _report_precheck(report, args.json)


def _report_precheck(report: PreCheckReport, as_json: bool) -> int:
    if as_json:
        _emit(report.to_json())
    else:
        _emit(report.render())
    return EXIT_OK if report.can_proceed else EXIT_FAIL


def _cmd_inject(args: argparse.Namespace) -> int:
    pid = _resolve_target(args)
    request = InjectionRequest(
        pid=pid,
        dll_path=args.dll,
        method=args.method,
        timeout=args.timeout,
        settle=args.settle,
        confirm_name=args.confirm,
        logger=_logger(args.verbose),
    )
    report = pipeline.inject(request)
    history.record(report)
    return _report_injection(report, args.json)


def _report_injection(report: InjectionReport, as_json: bool) -> int:
    if as_json:
        _emit(report.to_json())
    else:
        _emit(report.render())
    return EXIT_OK if report.ok else EXIT_FAIL


def _cmd_eject(args: argparse.Namespace) -> int:
    pid = _resolve_target(args)
    report = pipeline.eject(pid, args.dll, args.timeout)
    history.record(report, action="eject")
    return _report_injection(report, args.json)


def _cmd_launch(args: argparse.Namespace) -> int:
    mitigations: list[str] = []
    for item in args.mitigation:
        mitigations.extend(part for part in item.replace(",", " ").split() if part)
    try:
        report, launched = pipeline.launch_and_inject(
            args.exe,
            args.args,
            args.dll,
            method=args.method,
            mitigations=mitigations,
            timeout=args.timeout,
            settle=args.settle,
            suspended=args.suspended,
        )
    except (launcher.LaunchError, PrimitiveError) as exc:
        raise UsageError(f"启动失败：{exc}") from exc
    if args.dll:
        history.record(report)

    info = {
        "pid": launched.pid,
        "command_line": launched.command_line,
        "mitigations": list(launched.mitigations),
        "suspended": False,
        "resumed": not launched.suspended,
    }
    launched.close()  # 关句柄不会结束进程

    if args.json:
        payload = dict(info)
        if args.dll:
            payload["injection"] = report.to_dict()
        _emit(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        titles = [launcher.MITIGATION_TITLES.get(name, name) for name in launched.mitigations]
        _emit(f"已启动：pid {launched.pid}")
        _emit(f"  命令行: {launched.command_line}")
        _emit(f"  策略  : {'、'.join(titles) if titles else '无'}")
        if args.dll:
            _emit(report.render())
    if report is None:
        return EXIT_OK
    return EXIT_OK if report.ok else EXIT_FAIL


def _cmd_history(args: argparse.Namespace) -> int:
    if args.replay:
        entry = history.find(args.replay)
        if entry is None:
            raise UsageError(f"找不到与 {args.replay} 匹配的记录")
        dll = entry.get("dll", "")
        name = entry.get("target", "")
        pids = target.find_by_name(name) if name else []
        if not pids:
            raise UsageError(f"记录里的目标 {name} 当前没有运行，无法重放")
        request = InjectionRequest(pid=pids[0], dll_path=dll, method=entry.get("recipe") or "auto")
        report = pipeline.inject(request)
        history.record(report)
        return _report_injection(report, args.json)
    entries = history.recent(args.limit)
    if args.json:
        _emit(json.dumps(entries, ensure_ascii=False, indent=2))
    else:
        _emit(history.render(entries))
    return EXIT_OK


def _resolve_target(args: argparse.Namespace) -> int:
    if args.name:
        pids = target.find_by_name(args.name)
        if not pids:
            raise UsageError(f"没有找到进程 {args.name}")
        if len(pids) > 1:
            raise UsageError(f"{args.name} 有多个实例（{', '.join(map(str, pids))}），请改用 PID")
        return pids[0]
    if args.target:
        if not str(args.target).isdigit():
            raise UsageError(f"目标应该是 PID，收到 {args.target!r}")
        return int(args.target)
    raise UsageError("需要给 PID，或用 --name 指定进程名")


def _logger(verbose: bool) -> Logger:
    sink = ConsoleSink(min_severity=Severity.DEBUG if verbose else Severity.INFO)
    return Logger([sink])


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


def _cmd_call(args: argparse.Namespace) -> int:
    pid = _resolve_target(args)
    arguments = remote.parse_arguments(args.args)
    try:
        result = remote.call_export(
            pid, args.dll, args.export, arguments, timeout=args.timeout, cdecl=not args.stdcall
        )
    except (PrimitiveError, TargetError) as exc:
        raise UsageError(f"远程调用失败：{exc}") from exc
    if args.json:
        _emit(json.dumps({
            "function": result.function,
            "address": result.address,
            "value": result.value,
            "value_hex": f"0x{result.value:X}",
            "thread": result.tid,
        }, ensure_ascii=False, indent=2))
    else:
        _emit(result.render())
        _emit(f"  地址: 0x{result.address:X}（线程 {result.tid}）")
    return EXIT_OK


def _cmd_log(args: argparse.Namespace) -> int:
    pid = _resolve_target(args)
    server = pipe.LogServer(pid, lambda line: _emit(f"[{pid}] {line}"))
    server.start()
    _emit(f"跟踪 pid {pid} 的日志通道（Ctrl+C 结束）")
    deadline = time.monotonic() + args.timeout if args.timeout else None
    try:
        while deadline is None or time.monotonic() < deadline:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    for error in server.errors[:3]:
        _emit(f"  日志通道：{error}", sys.stderr)
    return EXIT_OK


def _cmd_watch(args: argparse.Namespace) -> int:
    deadline = time.monotonic() + args.timeout if args.timeout else None
    _emit(f"等待进程 {args.name} …")
    while True:
        pids = target.find_by_name(args.name)
        if pids:
            pid = pids[0]
            launcher.wait_ready(pid, timeout=3.0)
            report = pipeline.inject(
                InjectionRequest(pid=pid, dll_path=args.dll, method=args.method, settle=args.settle)
            )
            history.record(report)
            if args.json:
                _emit(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
                return EXIT_OK if report.ok else EXIT_FAIL
            _emit(report.render())
            return EXIT_OK if report.ok else EXIT_FAIL
        if deadline is not None and time.monotonic() >= deadline:
            raise UsageError(f"等待超时：{args.name} 没有出现")
        time.sleep(0.5)


def _cmd_gui(args: argparse.Namespace) -> int:
    from . import gui

    return gui.main(args.pid)


_HANDLERS = {
    "doctor": _cmd_doctor,
    "list": _cmd_list,
    "inspect": _cmd_inspect,
    "check": _cmd_check,
    "inject": _cmd_inject,
    "eject": _cmd_eject,
    "launch": _cmd_launch,
    "history": _cmd_history,
    "call": _cmd_call,
    "log": _cmd_log,
    "watch": _cmd_watch,
    "gui": _cmd_gui,
}

#: 已实现的子命令
IMPLEMENTED = frozenset(_HANDLERS)

"""注入流水线：预检 -> 执行 -> 分级验证 -> 诊断 -> 清理。

这里把「结果可信」落到实处：配方执行成功不等于注入成功，必须验证到落位（L1），
有条件时再验证握手（L2）与稳定观察（L3）。
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Callable

from . import diagnose, guard, launcher, pe, primitives, recipes, recommend, signature, target
from .log import Logger
from .pe import DllInfo, PeError
from .primitives import PrimitiveError, Transaction
from .recipes.base import InjectionFailure, Recipe, RecipeContext
from .report import (
    FAILED,
    PASSED,
    SKIPPED,
    Failure,
    InjectionReport,
    Level,
    PreCheckReport,
    RecipeOption,
    Step,
)
from .target import Module, TargetError, TargetProfile, host_bits

#: 模块列表可能稍晚才更新，落位核对重试几次
MODULE_POLL_ATTEMPTS = 10
MODULE_POLL_INTERVAL = 0.05

PING_CHALLENGE = 0x1234ABCD
PING_MAGIC = 0x50594A49  # "PYJI"

#: 这些前缀是 API 集名字，不是磁盘文件，检查依赖时跳过
API_SET_PREFIXES = ("api-ms-win-", "ext-ms-")


@dataclass
class InjectionRequest:
    """一次注入的全部参数。"""

    pid: int
    dll_path: str
    method: str = "auto"
    timeout: float = 10.0
    settle: float = 3.0
    confirm_name: str = ""
    logger: Logger | None = None
    #: 目标处于挂起状态时，核对模块前需要先恢复（R7 启动并注入用）
    resume: Callable[[], bool] | None = None


def precheck(pid: int, dll_path: str) -> PreCheckReport:
    """只读预检：能不能注入、有哪些配方可用、有什么风险。不写目标内存。"""
    return _inspect(pid, dll_path)[0]


def _inspect(pid: int, dll_path: str) -> tuple[PreCheckReport, TargetProfile | None, DllInfo | None]:
    report = PreCheckReport()
    dll_path = os.path.abspath(dll_path)

    try:
        # 等一小会加载器：刚启动的进程会有几十毫秒枚举不到模块，此时取不到函数地址
        profile = target.profile(pid, wait_modules=1.0)
    except TargetError as exc:
        report.block(f"目标不可用：{exc}")
        return (report, None, None)
    report.target = profile.to_dict()

    verdict = guard.check_profile(profile)
    if verdict.denied:
        report.block(f"护栏拒绝：{verdict.reason}")
    elif verdict.needs_confirmation:
        report.warn(f"护栏提示：{verdict.reason}（需要输入进程名确认）")

    if not profile.image_path:
        report.warn("读不到目标的映像路径，依赖与位数判断可能不准")
    if not profile.modules_ok:
        report.warn(
            "目标的模块列表暂时不可用（常见于挂起创建的进程）："
            "加载器还没建立模块链，R1 这类需要目标内函数地址的配方会失败"
        )
    if profile.bits == 0:
        report.block("无法判断目标位数")
    elif host_bits() == 32 and profile.bits == 64:
        report.block("本工具是 32 位构建，无法注入 64 位目标（请改用 x64 构建）")

    info: DllInfo | None = None
    try:
        info = pe.analyze(dll_path)
    except PeError as exc:
        report.block(f"DLL 不可用：{exc}")

    if info is not None:
        report.dll = info.to_dict()
        _check_dll(info, profile, report, dll_path)

    report.recipes = _recipe_options(profile, info, dll_path)
    if not any(option.usable for option in report.recipes) and report.can_proceed:
        reason = report.recipes[0].reason if report.recipes else "没有任何配方"
        report.block(f"没有可用配方：{reason}")
    return (report, profile, info)


def _check_dll(info: DllInfo, profile: TargetProfile, report: PreCheckReport, dll_path: str) -> None:
    if not info.is_dll:
        report.block("选中的文件不是 DLL（映像标志里没有 IMAGE_FILE_DLL）")
    if info.is_managed:
        report.block("这是 .NET 托管程序集：需要 CLR 宿主机制，不是注入问题，本工具不支持")
    if info.bits and profile.bits and info.bits != profile.bits:
        report.block(f"位数不符：DLL 是 {info.bits} 位（{info.arch}），目标是 {profile.bits} 位")

    result = signature.verify(info.path)
    info.has_signature = result.has_signature
    info.truthful_signature = result.trusted
    report.dll = info.to_dict()
    if profile.policies.get("signature"):
        if result.trusted:
            report.warn(f"目标要求微软签名镜像；该 DLL 的签名状态：{result.message}")
        else:
            report.block(
                f"目标开启了「仅允许微软签名镜像」，而该 DLL 的签名状态是「{result.message}」；"
                "按项目方案 1.2 不规避该策略"
            )
    elif not result.trusted:
        report.warn(f"DLL 签名状态：{result.message}（不影响一般目标）")

    loaded = module_by_path(profile, dll_path)
    if loaded is not None:
        report.warn(
            f"该 DLL 已在目标中加载（基址 0x{loaded.base:X}）：再注入只会增加引用计数，"
            "DllMain 不会执行；可先卸载再重注"
        )
    missing = missing_dependencies(info, profile)
    if missing:
        report.warn(f"以下依赖不在目标的搜索路径里：{', '.join(missing)}")


def missing_dependencies(info: DllInfo, profile: TargetProfile) -> list[str]:
    """静态估算依赖能否解析。与真实加载器的结果可能不同，只作提示。"""
    directories = _search_directories(profile)
    missing = []
    for name in info.imports:
        if name.lower().startswith(API_SET_PREFIXES):
            continue
        if any(os.path.isfile(os.path.join(directory, name)) for directory in directories):
            continue
        missing.append(name)
    return missing


def _search_directories(profile: TargetProfile) -> list[str]:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    directories = []
    if profile.image_path:
        directories.append(os.path.dirname(profile.image_path))
    if profile.bits == 32:
        directories.append(os.path.join(system_root, "SysWOW64"))
    directories.append(os.path.join(system_root, "System32"))
    directories.append(system_root)
    directories.append(os.getcwd())
    directories.extend(os.environ.get("PATH", "").split(os.pathsep))
    return [directory for directory in directories if directory]


def _recipe_options(profile: TargetProfile, info: DllInfo | None, dll_path: str) -> list[RecipeOption]:
    ctx = RecipeContext(
        profile=profile,
        dll=info or DllInfo(path=dll_path),
        dll_path=dll_path,
        handle=0,
        txn=Transaction(pid=profile.pid),
        logger=Logger(),
        timeout=0.0,
        report=InjectionReport(),
    )
    options = []
    for recipe in recipes.all_recipes():
        if recipe.launch_only:
            options.append(RecipeOption(recipe.id, recipe.name, False, "需要由本工具启动目标（launch）"))
            continue
        usable, reason = recipe.supports(ctx)
        options.append(RecipeOption(recipe.id, recipe.name, usable, reason))
    return recommend.order(options)


def module_by_path(profile: TargetProfile, dll_path: str) -> Module | None:
    """目标模块列表里对应这个 DLL 文件的模块；路径写法不同（短名 / 长名）也能对上。"""
    return target.find_module(profile.modules, dll_path)


def module_by_returned_handle(
    modules: Iterable[Module], dll_path: str, exit_code: int | None
) -> Module | None:
    """路径对不上时的另一条证据：``LoadLibrary`` 的返回值就是模块基址。

    远程线程的退出码是这个基址的低 32 位。同时要求文件名一致，避免与低 32 位恰好
    相同的别的模块混淆。文件名也接受「按系统代码页转换后」的样子：真实路径取不回来时
    （没有权限读目标），Toolhelp32 报的就是那种丢了字符的名字。
    """
    if exit_code is None:
        return None
    wanted = os.path.basename(dll_path).lower()
    accepted = {wanted, target.lossy_form(wanted)}
    for module in modules:
        if (module.base & 0xFFFFFFFF) == exit_code and module.name.lower() in accepted:
            return module
    return None


def inject(request: InjectionRequest) -> InjectionReport:
    """执行一次注入并给出分级验证结果。"""
    started = time.perf_counter()
    report = InjectionReport(pid=request.pid, dll=os.path.abspath(request.dll_path))

    pre, profile, dll_info = _inspect(request.pid, request.dll_path)
    report.warnings.extend(pre.warnings)
    if profile is not None:
        report.target = profile.name
        report.target_bits = profile.bits
    if dll_info is not None:
        report.dll_sha256 = dll_info.sha256
    if not pre.can_proceed or profile is None or dll_info is None:
        reason = pre.blockers[0] if pre.blockers else "预检未通过"
        report.failure = Failure.blocked(reason, "按预检提示处理后重试")
        report.elapsed_ms = _elapsed(started)
        return report

    verdict = guard.check_profile(profile)
    if verdict.needs_confirmation and request.confirm_name.lower() != profile.name.lower():
        report.failure = Failure.blocked(
            f"需要确认：{verdict.reason}", f"确认要注入时加 --confirm {profile.name}"
        )
        report.elapsed_ms = _elapsed(started)
        return report

    recipe = _choose_recipe(pre, request.method)
    if recipe is None:
        report.failure = Failure.blocked(
            f"没有可用的配方（指定的方式：{request.method}）", "用 check 命令查看每个配方不可用的原因"
        )
        report.elapsed_ms = _elapsed(started)
        return report
    # 显式指定配方时也要尊重它自己的前置条件：跨位数 APC / 钩子这类组合会直接崩目标
    chosen = next((option for option in pre.recipes if option.recipe_id == recipe.id), None)
    if chosen is not None and not chosen.usable:
        report.failure = Failure.blocked(f"{recipe.id} 不可用：{chosen.reason}", "换一个配方，或按提示处理后重试")
        report.elapsed_ms = _elapsed(started)
        return report
    report.recipe = recipe.describe()
    report.recipe_id = recipe.id
    report.min_success_level = Level.L2 if dll_info.sdk_exports else Level.L1

    try:
        handle = primitives.open_process(request.pid)
    except PrimitiveError as exc:
        report.failure = Failure.from_code(exc.api, exc.code, exc.detail)
        report.elapsed_ms = _elapsed(started)
        return report

    txn = Transaction(pid=request.pid)
    ctx = RecipeContext(
        profile=profile,
        dll=dll_info,
        dll_path=os.path.abspath(request.dll_path),
        handle=handle,
        txn=txn,
        logger=request.logger or Logger(),
        timeout=request.timeout,
        report=report,
    )
    try:
        _execute(recipe, ctx, report)
        if report.failure is None:
            _verify(ctx, report, request.settle, request.resume)
    finally:
        _cleanup(handle, txn, report)
        primitives.close_handle(handle)

    report.elapsed_ms = _elapsed(started)
    return report


def _elapsed(started: float) -> float:
    return round((time.perf_counter() - started) * 1000.0, 1)


def _choose_recipe(pre: PreCheckReport, method: str) -> Recipe | None:
    if method and method.lower() != "auto":
        return recipes.get(method)
    best = pre.best_recipe()
    return recipes.get(best.recipe_id) if best else None


def _execute(recipe: Recipe, ctx: RecipeContext, report: InjectionReport) -> None:
    started = time.perf_counter()
    ok = True
    try:
        recipe.run(ctx)
    except InjectionFailure as exc:
        ok = False
        _fail_with_diagnosis(exc, ctx, report)
    except PrimitiveError as exc:
        ok = False
        report.failure = Failure.from_code(exc.api, exc.code, exc.detail)
    report.add_step(
        Step(name=f"配方 {recipe.id} {recipe.name}", ok=ok, duration_ms=_elapsed(started))
    )


def _fail_with_diagnosis(exc: InjectionFailure, ctx: RecipeContext, report: InjectionReport) -> None:
    if exc.diagnose:
        code, note = diagnose.diagnose_load(ctx.profile, ctx.handle, ctx.dll_path, ctx.timeout, ctx.txn)
        report.add_step(Step(name="诊断桩", ok=bool(code), api="LoadLibraryW", detail=note))
        if code:
            report.failure = Failure.from_code("LoadLibraryW", code, exc.detail)
            return
        if note:
            report.warnings.append(note)
    report.failure = Failure.from_code(exc.api, exc.code, exc.detail)


def _verify(
    ctx: RecipeContext,
    report: InjectionReport,
    settle_seconds: float,
    resume: Callable[[], bool] | None = None,
) -> None:
    """L1 落位、L2 握手、L3 稳定观察。"""
    recipe = recipes.get(report.recipe_id)
    if recipe is not None and recipe.no_loader:
        # 手动映射 / 反射式：目标模块表里没有记录，落位靠「映像内存确实存在」判定
        base = report.module_base
        region = target.region_of(ctx.profile.pid, base) if base else None
        if base and region is not None and region["state"] == 0x1000:
            report.mark(Level.L1, PASSED)
        else:
            report.mark(Level.L1, FAILED)
            report.failure = Failure.blocked(
                "映像没有建立：目标里找不到映射后的内存区域",
                "用 inspect 查看目标内存；手动映射对 DLL 与目标都有额外要求，见方案第 5 节",
            )
        if Level.L0.name not in report.validation:
            report.mark(Level.L0, PASSED)
        if report.failure is not None:
            return
        if "PyInjector_Ping" in ctx.dll.sdk_exports:
            _verify_ping(ctx, report)
        else:
            report.mark(Level.L2, SKIPPED)
        _settle(ctx, report, settle_seconds)
        return

    modules, error = _reload_modules(ctx.profile, ctx.dll_path, resume)
    if error is not None:
        report.mark(Level.L1, SKIPPED)
        report.warnings.append(f"无法核对模块列表：{error}")
        report.failure = Failure.blocked(
            "模块核对没有完成，注入结果未确认",
            "目标可能仍处于挂起状态；恢复后重新执行 check 确认模块是否已加载",
        )
        return
    ctx.profile.modules = modules
    module = module_by_path(ctx.profile, ctx.dll_path)
    if module is None:
        module = module_by_returned_handle(modules, ctx.dll_path, report.exit_code)
        if module is not None:
            report.warnings.append(f"目标登记的模块路径是另一种写法：{module.path}")

    # 没有「远程调用返回」这一步的配方（劫持、APC、钩子、Early Bird）自己标了跳过
    if Level.L0.name not in report.validation:
        report.mark(Level.L0, PASSED)
    if module is None:
        report.mark(Level.L1, FAILED)
        report.failure = diagnose.explain_missing_module(
            os.path.basename(ctx.dll_path), ctx.dll.imports, report.exit_code, modules
        )
        return
    report.module_base = module.base
    report.mark(Level.L1, PASSED)

    if "PyInjector_Ping" in ctx.dll.sdk_exports:
        _verify_ping(ctx, report)
    else:
        report.mark(Level.L2, SKIPPED)

    _settle(ctx, report, settle_seconds)


def _settle(ctx: RecipeContext, report: InjectionReport, settle_seconds: float) -> None:
    stable, warnings, exit_code = primitives.settle(ctx.profile.pid, settle_seconds, handle=ctx.handle)
    report.warnings.extend(warnings)
    if stable:
        report.mark(Level.L3, PASSED)
    else:
        report.mark(Level.L3, FAILED)
        if report.failure is None:
            report.failure = Failure.blocked(
                f"观察期内目标退出（{diagnose.describe_exit(exit_code)}），注入可能引发了崩溃",
                "用 --settle 0 缩短观察期，或查看系统应用日志里的错误模块",
            )


def _reload_modules(
    profile: TargetProfile,
    dll_path: str,
    resume: Callable[[], bool] | None = None,
) -> tuple[list[Module], str | None]:
    """重新枚举模块并等新模块出现。

    挂起创建的进程枚举不到模块（错误 299：加载器还没建立模块链），
    此时若给了 ``resume`` 就先恢复进程再试，这样 R7「启动并注入」才能拿到可信结果。
    """
    last_error = ""
    for attempt in range(MODULE_POLL_ATTEMPTS):
        try:
            modules = target.modules_of(profile.pid)
        except TargetError as exc:
            last_error = str(exc)
            if resume is not None and attempt == 0:
                resume()
                time.sleep(0.2)
            else:
                time.sleep(MODULE_POLL_INTERVAL)
            continue
        profile.modules = modules
        if module_by_path(profile, dll_path) is not None:
            return (modules, None)
        time.sleep(MODULE_POLL_INTERVAL)
    if last_error:
        return ([], last_error)
    return (profile.modules, None)


def _verify_ping(ctx: RecipeContext, report: InjectionReport) -> None:
    """L2：远程调用 PyInjector_Ping，验证入口点执行完、导出可调用。"""
    recipe = recipes.get(report.recipe_id)
    if recipe is not None and recipe.no_loader:
        # 模块表里没有记录，导出地址 = 映像基址 + 磁盘上的导出 RVA
        rva, forwarder = pe.export_rva_in_file(ctx.dll_path, "PyInjector_Ping")
        if rva is None or forwarder:
            report.mark(Level.L2, SKIPPED)
            report.warnings.append("手动映射的 DLL 找不到 PyInjector_Ping 的固定地址，跳过 L2")
            return
        address = (report.module_base or 0) + rva
    else:
        try:
            address = primitives.remote_export(
                ctx.profile, os.path.basename(ctx.dll_path), "PyInjector_Ping"
            )
        except PrimitiveError as exc:
            report.mark(Level.L2, SKIPPED)
            report.warnings.append(f"无法解析 Ping 导出：{exc}")
            return
    expected = PING_CHALLENGE ^ PING_MAGIC
    thread = primitives.run_remote_thread(ctx.handle, address, PING_CHALLENGE, ctx.timeout)
    ctx.txn.note_thread(thread.tid)
    if thread.status == "ok" and thread.exit_code == expected:
        report.mark(Level.L2, PASSED)
        return
    report.mark(Level.L2, FAILED)
    report.warnings.append(
        f"Ping 握手未通过（退出码 {thread.exit_code}，期望 {expected}）："
        "DLL 已加载，但入口点可能没有执行完"
    )


def _cleanup(handle: int, txn: Transaction, report: InjectionReport) -> None:
    for allocation in txn.pending_allocations():
        primitives.free_quietly(handle, allocation, report.warnings)
    if txn.threads:
        report.warnings.append(
            f"本次在目标里创建了 {len(txn.threads)} 个线程（ID：{', '.join(map(str, txn.threads))}）"
        )
    report.warnings.extend(txn.notes)


def eject(pid: int, dll_path: str, timeout: float = 10.0) -> InjectionReport:
    """远程调用 FreeLibrary 卸载 DLL，并回读模块列表确认（引用计数大于 1 时返回值会说谎）。"""
    started = time.perf_counter()
    report = InjectionReport(pid=pid, dll=os.path.abspath(dll_path), recipe="卸载（FreeLibrary）")
    try:
        # 等加载器就绪：目标若是刚启动的，模块链可能还没建完
        profile = target.profile(pid, wait_modules=1.0)
    except TargetError as exc:
        report.failure = Failure.blocked(str(exc))
        report.elapsed_ms = _elapsed(started)
        return report

    report.target = profile.name
    report.target_bits = profile.bits
    module = module_by_path(profile, dll_path)
    if module is None:
        report.failure = Failure.blocked(
            f"目标里没有加载 {os.path.basename(dll_path)}", "无需卸载"
        )
        report.elapsed_ms = _elapsed(started)
        return report
    report.module_base = module.base

    try:
        handle = primitives.open_process(pid)
    except PrimitiveError as exc:
        report.failure = Failure.from_code(exc.api, exc.code, exc.detail)
        report.elapsed_ms = _elapsed(started)
        return report

    try:
        address = primitives.remote_export(profile, "kernel32.dll", "FreeLibrary")
        thread = primitives.run_remote_thread(handle, address, module.base, timeout)
        if thread.status != "ok":
            report.failure = Failure.blocked(
                "FreeLibrary 调用超时", "DLL 内可能还有线程在运行", api="FreeLibrary"
            )
        elif not thread.exit_code:
            report.failure = Failure.from_code("FreeLibrary", 0, "FreeLibrary 返回 FALSE")
        elif _module_still_present(pid, dll_path):
            report.failure = Failure.blocked(
                "FreeLibrary 返回成功但模块仍在（引用计数大于 1）",
                "再执行一次卸载，或确认是否还有组件持有该模块的引用",
                api="FreeLibrary",
            )
        else:
            report.mark(Level.L1, PASSED)
    except PrimitiveError as exc:
        report.failure = Failure.from_code(exc.api, exc.code, exc.detail)
    finally:
        primitives.close_handle(handle)
    report.elapsed_ms = _elapsed(started)
    return report


def _module_still_present(pid: int, dll_path: str) -> bool:
    for _ in range(MODULE_POLL_ATTEMPTS):
        modules = target.modules_of(pid)
        if target.find_module(modules, dll_path) is None:
            return False
        time.sleep(MODULE_POLL_INTERVAL)
    return True


def describe_target(pid: int) -> TargetProfile:
    """给 inspect 命令用。稍等加载器，避免刚启动的目标显示不出模块。"""
    return target.profile(pid, wait_modules=0.5)


def launch_and_inject(
    exe: str,
    args: str = "",
    dll_path: str = "",
    *,
    method: str = "auto",
    mitigations: list[str] | tuple[str, ...] = (),
    timeout: float = 10.0,
    settle: float = 1.0,
    no_window: bool = True,
    suspended: bool = False,
    confirm_name: str = "",
    logger: Logger | None = None,
) -> tuple[InjectionReport, launcher.Launched]:
    """启动目标并按需注入。返回（报告, 启动结果）；调用方负责 ``Launched.close()``。

    ``method`` 为 auto / R6 / R7 时先挂起创建，等 DLL 落位后再恢复主线程；
    其余方法按普通方式启动，加载器就绪后走与 ``inject`` 相同的流程。
    """
    started = time.perf_counter()
    choice = method.lower()
    if suspended and choice not in ("auto", "r6", "r7"):
        launched = launcher.launch(exe, args, suspended=False, mitigations=mitigations, no_window=no_window)
        report = InjectionReport(pid=launched.pid, target=os.path.basename(exe))
        report.failure = Failure.blocked(
            f"挂起创建时不能用 {method}：它的前提是加载器已就绪",
            "挂起创建请用 R6（Early Bird）或 R7（启动并注入），或去掉 --suspended",
        )
        report.elapsed_ms = _elapsed(started)
        return (report, launched)
    launch_time = choice in ("r6", "r7") or (choice == "auto" and suspended and bool(dll_path))
    launched = launcher.launch(exe, args, suspended=launch_time, mitigations=mitigations, no_window=no_window)
    report = InjectionReport(pid=launched.pid, target=os.path.basename(exe))
    if not dll_path:
        report.elapsed_ms = _elapsed(started)
        return (report, launched)

    report.dll = os.path.abspath(dll_path)
    try:
        if not launch_time:
            report = inject(
                InjectionRequest(pid=launched.pid, dll_path=dll_path, method=method, timeout=timeout, settle=settle)
            )
            report.target = os.path.basename(exe)
            return (report, launched)
        _launch_time_inject(launched, report, dll_path, method, timeout, settle, confirm_name, logger, started)
    except (PeError, launcher.LaunchError) as exc:
        report.failure = Failure.blocked(str(exc))
    finally:
        if launched.suspended:
            launched.resume()
    report.elapsed_ms = _elapsed(started)
    return (report, launched)


def _launch_time_inject(
    launched: launcher.Launched,
    report: InjectionReport,
    dll_path: str,
    method: str,
    timeout: float,
    settle: float,
    confirm_name: str,
    logger: Logger | None,
    started: float,
) -> None:
    try:
        info = pe.analyze(dll_path)
    except PeError as exc:
        report.failure = Failure.blocked(f"DLL 无法解析：{exc}")
        return
    try:
        profile = target.profile(launched.pid, with_modules=False)
    except TargetError as exc:
        report.failure = Failure.blocked(f"目标不可用：{exc}")
        return
    report.target = profile.name
    report.target_bits = profile.bits
    report.dll_sha256 = info.sha256

    pre = PreCheckReport()
    pre.target = profile.to_dict()
    _check_dll(info, profile, pre, dll_path)
    verdict = guard.check_profile(profile)
    if verdict.denied:
        pre.block(f"护栏拒绝：{verdict.reason}")
    elif verdict.needs_confirmation and confirm_name.lower() != profile.name.lower():
        pre.block(f"需要确认：{verdict.reason}")
    report.warnings.extend(pre.warnings)
    if pre.blockers:
        report.failure = Failure.blocked(pre.blockers[0], "按预检提示处理后重试")
        return

    recipe_id = "R6" if method.lower() == "r6" else "R7"
    recipe = recipes.get(recipe_id)
    report.recipe = recipe.describe()
    report.recipe_id = recipe.id
    report.min_success_level = Level.L2 if info.sdk_exports else Level.L1

    found = target.find_export_by_scan(launched.pid, "LdrLoadDll", profile.bits)
    if found is None:
        report.failure = Failure.blocked("目标里找不到 ntdll!LdrLoadDll，无法在加载器就绪前注入")
        return
    ldr_address = found[0] + found[1]

    try:
        handle = primitives.open_process(launched.pid)
    except PrimitiveError as exc:
        report.failure = Failure.from_code(exc.api, exc.code, exc.detail)
        return

    txn = Transaction(pid=launched.pid)
    ctx = RecipeContext(
        profile=profile,
        dll=info,
        dll_path=os.path.abspath(dll_path),
        handle=handle,
        txn=txn,
        logger=logger or Logger(),
        timeout=timeout,
        report=report,
        launch=launched,
        ldr_load_dll=ldr_address,
    )
    usable, reason = recipe.supports(ctx)
    if not usable:
        report.failure = Failure.blocked(f"{recipe.id} 不可用：{reason}", "换一个配方，或按提示处理后重试")
        _cleanup(handle, txn, report)
        primitives.close_handle(handle)
        return
    try:
        _execute(recipe, ctx, report)
        if report.failure is None:
            _verify(ctx, report, settle, resume=launched.resume)
    finally:
        _cleanup(handle, txn, report)
        primitives.close_handle(handle)

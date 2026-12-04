"""构建靶场样例（x64 与 x86）。

    python tools/build_samples.py            # 两个架构都建
    python tools/build_samples.py --arch x64 # 只建 x64

需要 CMake 与 Visual Studio 的 C 工具链。产物在 samples/build/<arch>/Release/。

CMake 生成器按本机实际安装的 Visual Studio 自动选择：开发机上是 VS 2022，
GitHub 的 windows-latest（Windows Server 2025）上是 VS 2026，写死任何一个都会在另一边失败。
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "samples")
CMAKE_CANDIDATES = (
    "cmake",
    r"C:\Program Files\CMake\bin\cmake.exe",
    r"C:\Program Files (x86)\CMake\bin\cmake.exe",
)
#: 优先使用的 Visual Studio 生成器，新版本在前
PREFERRED_GENERATORS = ("Visual Studio 18 2026", "Visual Studio 17 2022")
PLATFORMS = {"x64": "x64", "x86": "Win32"}


def find_cmake() -> str:
    for candidate in CMAKE_CANDIDATES:
        found = shutil.which(candidate) if os.sep not in candidate else candidate
        if found and os.path.isfile(found):
            return found
    raise SystemExit("找不到 cmake，请先安装 CMake 并加入 PATH")


def available_generators(cmake: str) -> list[str]:
    """本机可用的 CMake 生成器（``cmake --help`` 里带星号的那些）。"""
    result = subprocess.run(
        [cmake, "--help"], check=True, capture_output=True, text=True, errors="replace"
    )
    generators: list[str] = []
    in_section = False
    for line in result.stdout.splitlines():
        if line.strip() == "Generators":
            in_section = True
            continue
        if not in_section:
            continue
        if not line.strip():
            if generators:
                break
            continue
        if line.startswith("*"):
            name = line[1:].strip().split("=", 1)[0].strip()
            generators.append(name)
    return generators


def choose_generator(cmake: str) -> str:
    available = available_generators(cmake)
    for name in PREFERRED_GENERATORS:
        if name in available:
            return name
    for name in available:
        if name.startswith("Visual Studio ") and " " in name[len("Visual Studio ") :]:
            return name
    raise SystemExit(
        "找不到可用的 Visual Studio 生成器。本机可用："
        + (", ".join(available) or "无")
        + "。请安装 Visual Studio 的「使用 C++ 的桌面开发」工作负载。"
    )


def build(cmake: str, arch: str, generator: str, warnings_as_errors: bool) -> None:
    build_dir = os.path.join(SOURCE, "build", arch)
    configure = [cmake, "-S", SOURCE, "-B", build_dir, "-G", generator, "-A", PLATFORMS[arch]]
    option = "ON" if warnings_as_errors else "OFF"
    configure.append(f"-DSAMPLES_WERROR={option}")
    print(f"== 配置 {arch}（生成器 {generator}）==")
    subprocess.run(configure, check=True)
    print(f"== 构建 {arch} ==")
    subprocess.run([cmake, "--build", build_dir, "--config", "Release"], check=True)
    print(f"产物：{os.path.join(build_dir, 'Release')}")


def main(argv: list[str] | None = None) -> int:
    # 提示里有中文：输出重定向到管道时 Python 按系统代码页编码，英文系统（CI）上是 cp1252，
    # 遇到中文会直接抛 UnicodeEncodeError。编不了的字符替换掉，不让输出本身导致脚本失败。
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")

    parser = argparse.ArgumentParser(description="构建靶场样例")
    parser.add_argument("--arch", action="append", choices=sorted(PLATFORMS), help="只构建指定架构，可重复")
    parser.add_argument(
        "--warnings-as-errors",
        action="store_true",
        help="把编译器警告当错误（默认关闭：换编译器版本时新出现的警告不该让构建失败）",
    )
    args = parser.parse_args(argv)

    if sys.platform != "win32":
        raise SystemExit("样例只能在 Windows 上构建")
    cmake = find_cmake()
    generator = choose_generator(cmake)
    for arch in args.arch or ["x64", "x86"]:
        build(cmake, arch, generator, args.warnings_as_errors)
    return 0


if __name__ == "__main__":
    sys.exit(main())

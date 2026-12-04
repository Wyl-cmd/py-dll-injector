"""构建靶场样例（x64 与 x86）。

    python tools/build_samples.py            # 两个架构都建
    python tools/build_samples.py --arch x64 # 只建 x64

需要 CMake 与 Visual Studio 的 C 工具链。产物在 samples/build/<arch>/Release/。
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
GENERATOR = "Visual Studio 17 2022"
PLATFORMS = {"x64": "x64", "x86": "Win32"}


def find_cmake() -> str:
    for candidate in CMAKE_CANDIDATES:
        path = shutil.which(candidate) if os.sep not in candidate else candidate
        if path and os.path.isfile(path):
            return path
    raise SystemExit("找不到 cmake，请先安装 CMake 并加入 PATH")


def build(cmake: str, arch: str) -> None:
    build_dir = os.path.join(SOURCE, "build", arch)
    platform = PLATFORMS[arch]
    configure = [cmake, "-S", SOURCE, "-B", build_dir, "-G", GENERATOR, "-A", platform]
    print(f"== 配置 {arch} ==")
    subprocess.run(configure, check=True)
    print(f"== 构建 {arch} ==")
    subprocess.run([cmake, "--build", build_dir, "--config", "Release"], check=True)
    release = os.path.join(build_dir, "Release")
    print(f"产物：{release}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="构建靶场样例")
    parser.add_argument("--arch", action="append", choices=sorted(PLATFORMS), help="只构建指定架构，可重复")
    args = parser.parse_args(argv)

    if sys.platform != "win32":
        raise SystemExit("样例只能在 Windows 上构建")
    cmake = find_cmake()
    for arch in args.arch or ["x64", "x86"]:
        build(cmake, arch)
    return 0


if __name__ == "__main__":
    sys.exit(main())

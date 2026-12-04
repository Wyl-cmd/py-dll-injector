# 靶场样例：探针 DLL、靶子进程、SDK
#
# 构建（x64 与 x86 各一套，生成器按本机的 Visual Studio 自动选择）：
#   python tools/build_samples.py
#
# 或手动：
#   cmake -S samples -B samples/build/x64 -G "Visual Studio 17 2022" -A x64
#   cmake --build samples/build/x64 --config Release
cmake_minimum_required(VERSION 3.20)
project(pyinjector_samples LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(SAMPLES_WERROR "把编译器警告当错误" OFF)

if(MSVC)
    # /utf-8：源码是 UTF-8（含中文注释），不指定会按本地代码页读并报 C4819
    add_compile_options(/W4 /utf-8)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
    # 警告当错误只在显式要求时开启：换编译器版本时新出现的警告不该让构建失败
    if(SAMPLES_WERROR)
        add_compile_options(/WX)
    endif()
endif()

add_library(probe SHARED
    probe/dllmain.c
    sdk/pyinjector_sdk.c
)
target_include_directories(probe PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/sdk)
set_target_properties(probe PROPERTIES OUTPUT_NAME "probe" PREFIX "")

add_executable(target target/target.c)
target_link_libraries(target PRIVATE user32)

message(STATUS "样例架构: ${CMAKE_SIZEOF_VOID_P} 字节指针")

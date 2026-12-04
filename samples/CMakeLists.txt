# 靶场样例：探针 DLL、靶子进程、SDK
#
# 构建（x64 与 x86 各一套）：
#   cmake -S samples -B samples/build/x64 -G "Visual Studio 17 2022" -A x64
#   cmake -S samples -B samples/build/x86 -G "Visual Studio 17 2022" -A Win32
#   cmake --build samples/build/x64 --config Release
#   cmake --build samples/build/x86 --config Release
cmake_minimum_required(VERSION 3.20)
project(pyinjector_samples LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    # /utf-8：源码是 UTF-8（含中文注释），不指定会按本地代码页读并报 C4819
    # 统一到 /W4，并把告警当错误，样例代码本身不能有含糊的地方
    add_compile_options(/W4 /WX /utf-8)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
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

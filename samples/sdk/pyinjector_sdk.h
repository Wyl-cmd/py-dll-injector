/*
 * py-dll-injector SDK —— 单头文件约定
 *
 * 全部导出都是可选的：DLL 没有这些导出也能被注入，只是工具会少做一层验证。
 *   PyInjector_Ping     L2 握手：返回 challenge ^ PYINJECTOR_PING_MAGIC
 *   PyInjector_OnInject 注入器在 L1 之后新建线程调用（重活放这里，不要放 DllMain）
 *   PyInjector_OnEject  卸载前调用
 *   PyInjector_Log      写一行日志到注入器的日志通道
 *   PyInjector_HookProc R8 用：跨进程钩子的回调（必须是导出，系统会在目标里调用它）
 *   PyInjector_Add      远程调用示例：返回两个整数之和
 */
#ifndef PYINJECTOR_SDK_H
#define PYINJECTOR_SDK_H

#include <windows.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PYINJECTOR_PING_MAGIC 0x50594A49u

__declspec(dllexport) uint32_t PyInjector_Ping(uint32_t challenge);
__declspec(dllexport) void PyInjector_OnInject(void);
__declspec(dllexport) void PyInjector_OnEject(void);
__declspec(dllexport) int PyInjector_Log(const char *message);
__declspec(dllexport) LRESULT CALLBACK PyInjector_HookProc(int code, WPARAM wparam, LPARAM lparam);
__declspec(dllexport) int PyInjector_Add(int a, int b);

#ifdef __cplusplus
}
#endif

#endif /* PYINJECTOR_SDK_H */

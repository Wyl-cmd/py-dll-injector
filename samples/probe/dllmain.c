/*
 * 测试用 DLL：验证注入是否真的加载成功（L1）并能被远程调用（L2）。
 *
 * DllMain 里只做最轻的事：加载器锁内做重活会死锁，这一点写进文档也写进代码。
 */
#include <windows.h>

#include "../sdk/pyinjector_sdk.h"

/* R8：钩子的回调。系统在目标线程里调用它；必须把消息继续传下去。 */
LRESULT CALLBACK PyInjector_HookProc(int code, WPARAM wparam, LPARAM lparam)
{
    return CallNextHookEx(NULL, code, wparam, lparam);
}

/* 远程调用示例：两个整数相加。x86 上按 cdecl 调用。 */
int PyInjector_Add(int a, int b)
{
    return a + b;
}

BOOL WINAPI DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}

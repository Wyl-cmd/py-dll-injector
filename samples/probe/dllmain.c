/*
 * 测试用 DLL：验证注入是否真的加载成功（L1）并能被远程调用（L2）。
 *
 * DllMain 里只做最轻的事：加载器锁内做重活会死锁，这一点写进文档也写进代码。
 */
#include <windows.h>

#include "../sdk/pyinjector_sdk.h"

BOOL WINAPI DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}

/*
 * py-dll-injector SDK 实现
 *
 * 日志通道：命名管道 \\.\pipe\py-dll-injector-<目标PID>，由注入器创建。
 * 通道不存在时静默丢弃——SDK 绝不能因为日志而阻塞或影响宿主。
 */
#include "pyinjector_sdk.h"

#include <stdio.h>
#include <string.h>

static HANDLE g_pipe = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_lock;
static LONG g_lock_state = 0; /* 0=未初始化 1=初始化中 2=就绪 */

static void ensure_lock(void)
{
    LONG state = InterlockedCompareExchange(&g_lock_state, 1, 0);
    if (state == 0) {
        InitializeCriticalSection(&g_lock);
        InterlockedExchange(&g_lock_state, 2);
        return;
    }
    while (InterlockedCompareExchange(&g_lock_state, 2, 2) != 2) {
        Sleep(0);
    }
}

static HANDLE open_channel(void)
{
    wchar_t name[64];
    _snwprintf_s(name, 64, _TRUNCATE, L"\\\\.\\pipe\\py-dll-injector-%lu",
                 (unsigned long)GetCurrentProcessId());
    return CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
}

uint32_t PyInjector_Ping(uint32_t challenge)
{
    return challenge ^ PYINJECTOR_PING_MAGIC;
}

int PyInjector_Log(const char *message)
{
    DWORD length;
    DWORD written = 0;
    HANDLE pipe;
    int ok = 0;

    if (message == NULL) {
        return 0;
    }
    length = (DWORD)strlen(message);
    ensure_lock();
    EnterCriticalSection(&g_lock);
    if (g_pipe == INVALID_HANDLE_VALUE) {
        g_pipe = open_channel();
    }
    pipe = g_pipe;
    if (pipe != INVALID_HANDLE_VALUE) {
        /* 行协议：消息末尾补一个换行，注入器按行切分 */
        if (WriteFile(pipe, message, length, &written, NULL) && written == length) {
            if (length == 0 || message[length - 1] != '\n') {
                WriteFile(pipe, "\n", 1, &written, NULL);
            }
            ok = 1;
        } else {
            CloseHandle(pipe);
            g_pipe = INVALID_HANDLE_VALUE;
        }
    }
    LeaveCriticalSection(&g_lock);
    return ok;
}

void PyInjector_OnInject(void)
{
    PyInjector_Log("OnInject\n");
}

void PyInjector_OnEject(void)
{
    PyInjector_Log("OnEject\n");
}

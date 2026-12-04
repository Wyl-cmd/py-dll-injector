/*
 * 注入靶子：给各配方提供「有可警醒线程 / 有消息循环 / 启动慢」的目标。
 *
 * 参数：
 *   --alertable        创建一个处于可警醒等待的线程（测 APC 注入）
 *   --window           创建一个有消息循环的窗口（测 SetWindowsHookEx）
 *   --delay N          先休眠 N 秒再开始心跳（测启动并注入、Early Bird）
 *   --beats N          心跳次数上限，0 表示一直跳
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_alertable_ready = 0;

static DWORD WINAPI alertable_thread(LPVOID parameter)
{
    (void)parameter;
    InterlockedExchange(&g_alertable_ready, 1);
    for (;;) {
        /* 可警醒等待：APC 注入要靠这个状态才有机会执行 */
        DWORD result = SleepEx(INFINITE, TRUE);
        if (result == WAIT_IO_COMPLETION) {
            printf("apc\n");
            fflush(stdout);
        }
    }
}

static LRESULT CALLBACK wnd_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(window, message, wparam, lparam);
    }
}

static DWORD WINAPI window_thread(LPVOID parameter)
{
    (void)parameter;
    WNDCLASSW cls;
    MSG message;
    HWND window;

    ZeroMemory(&cls, sizeof(cls));
    cls.lpfnWndProc = wnd_proc;
    cls.hInstance = GetModuleHandleW(NULL);
    cls.lpszClassName = L"PyInjectorTargetWindow";
    if (!RegisterClassW(&cls)) {
        return 1;
    }
    window = CreateWindowExW(0, cls.lpszClassName, L"py-dll-injector target", WS_OVERLAPPEDWINDOW,
                             CW_USEDEFAULT, CW_USEDEFAULT, 320, 200, NULL, NULL, cls.hInstance, NULL);
    if (window == NULL) {
        return 1;
    }
    ShowWindow(window, SW_SHOWMINNOACTIVE);
    while (GetMessageW(&message, NULL, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return 0;
}

int main(int argc, char **argv)
{
    int use_alertable = 0;
    int use_window = 0;
    int delay_seconds = 0;
    int beats = 0;
    int i;
    int beat = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--alertable") == 0) {
            use_alertable = 1;
        } else if (strcmp(argv[i], "--window") == 0) {
            use_window = 1;
        } else if (strcmp(argv[i], "--delay") == 0 && i + 1 < argc) {
            delay_seconds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--beats") == 0 && i + 1 < argc) {
            beats = atoi(argv[++i]);
        }
    }

    printf("pid=%lu bits=%d\n", (unsigned long)GetCurrentProcessId(), (int)(sizeof(void *) * 8));
    fflush(stdout);

    if (use_alertable) {
        CreateThread(NULL, 0, alertable_thread, NULL, 0, NULL);
        while (InterlockedCompareExchange(&g_alertable_ready, 1, 1) != 1) {
            Sleep(10);
        }
    }
    if (use_window) {
        CreateThread(NULL, 0, window_thread, NULL, 0, NULL);
    }
    if (delay_seconds > 0) {
        Sleep((DWORD)delay_seconds * 1000);
    }

    for (;;) {
        printf("beat %d\n", beat++);
        fflush(stdout);
        if (beats > 0 && beat >= beats) {
            break;
        }
        Sleep(2000);
    }
    return 0;
}

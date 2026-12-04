# py-dll-injector（DLL 注入工具）

Windows 下的 DLL 注入工具，用 Python 编写，注入相关的系统调用全部通过 ctypes 实现。它的重点是**结果可验证**：每次注入都给出分级验证的结论。远程线程跑完不算成功，模块确实出现在目标进程里才算。

> 本工具用于系统编程学习、兼容性测试、逆向工程研究等合法场景，只应作用于你有权操作的进程。详见[安全与法律注意事项](#安全与法律注意事项)。

## 当前进度

项目按 [项目方案.md](项目方案.md) 分阶段推进，目前完成到阶段 2。

| 能力 | 状态 |
| --- | --- |
| 注入内核：预检 → 执行 → 分级验证 → 诊断 → 清理 | 可用 |
| 加载器类配方：R1 `CreateRemoteThread`、R2 `NtCreateThreadEx`、R3 `RtlCreateUserThread`、R4 线程劫持、R5 APC、R6 Early Bird、R7 启动并注入、R8 `SetWindowsHookEx`、R9 原生加载桩 | 可用 |
| 手动映射（R10，不经加载器） | 可用（带 TLS 回调的 DLL、开启 CFG 的目标除外） |
| 反射式注入（R11） | 未实现（阶段 5 剩余部分） |
| 64 位工具注入 32 位目标 | 可用（R5 / R8 / R6 不支持跨位数，会在预检说明原因） |
| 调试套件：`call`、`log`、`watch`、崩溃归因、历史重放 | 可用 |
| 图形界面：`pyinjector gui`（旧 `dll_injector_gui.py` 为兼容入口） | 可用 |
| 打包：目录模式、关闭 UPX、x64 | 可用；32 位构建待验证 |

## 环境要求

- Windows 10 / 11，x64。不支持 Windows 7 / 8.1，不支持 ARM64 原生进程。
- Python 3.9 – 3.13。推荐 64 位：64 位工具既能注入 64 位目标，也能注入 32 位目标。
- 列出进程、预检不需要管理员权限；注入完整性级别更高的进程（多数系统进程、以管理员身份运行的程序）需要。

## 下载

已发布的 Windows x64 构建：[Releases · v0.1.0](https://github.com/Wyl-cmd/py-dll-injector/releases/tag/v0.1.0)

解压后运行 `pyinjector.exe doctor` 自检，或用 `pyinjector.exe gui` 打开界面。
zip 的 SHA256 也会附在发布页的 `SHA256SUMS.txt` 里；当前构建的校验和是
`6ccdaa0eac11eb59ff0ae6e8d3c35d13a4672ced03211426b20a7d027ba55204`。

## 安装

```bash
git clone https://github.com/Wyl-cmd/py-dll-injector.git
cd py-dll-injector
python -m pip install -e .
pyinjector doctor
```

运行依赖只有 `psutil` 和 `pefile`。

## 上手

目标统一写成 PID，或者用 `--name` 指定进程名。

```bash
pyinjector doctor                                  # 自检
pyinjector list --search notepad                   # 列出进程：位数、路径、可注入性
pyinjector inspect --name notepad.exe              # 目标画像：位数、完整性、缓解策略、已加载模块
pyinjector check 1234 --dll C:\path\to\your.dll    # 预检：只读，不写入、不建线程
pyinjector inject 1234 --dll C:\path\to\your.dll   # 注入
pyinjector eject 1234 --dll C:\path\to\your.dll    # 卸载
```

下面是一次完整的真实运行，用的是仓库里的靶场样例（本机路径已改写）：

```text
> pyinjector doctor
环境自检：可以运行
  工具    : 64 位，Python 3.11.5
  系统    : Windows 10.0（build 26300），本机架构 x64
  权限    : 非管理员，会话 1
  必需接口: 已解析 30 项，缺失 0 项
    kernel32 25 项，advapi32 2 项，ntdll 2 项，kernelbase 1 项（加 -v 查看明细）
  警告    : 非管理员：无法注入完整性级别更高的进程，必要时请以管理员身份重启

> pyinjector list --search target
    PID  位数  会话   名称                        说明            路径
  25900  64    1      target.exe                                  C:\work\py-dll-injector\samples\build\x64\Release\target.exe
共 1 个进程

> pyinjector check 25900 --dll samples\build\x64\Release\probe.dll
预检结果：可以注入
  目标 : target.exe (pid 25900, 64 位)
  配方 :
  [可用] R1 CreateRemoteThread + LoadLibraryW
  警告 : DLL 签名状态：没有签名（不影响一般目标）

> pyinjector inject 25900 --dll samples\build\x64\Release\probe.dll
注入结果：成功（L3 稳定观察）
  目标 : target.exe (pid 25900, 64 位)
  DLL  : C:\work\py-dll-injector\samples\build\x64\Release\probe.dll，sha256 f16f45b664fe…
  配方 : R1 CreateRemoteThread + LoadLibraryW
  基址 : 0x7FF8060C0000
  耗时 : 1025 ms
  验证 : L0 通过 / L1 通过 / L2 通过 / L3 通过
  步骤 :
  [ok] 配方 R1 CreateRemoteThread + LoadLibraryW  14.6 ms
  警告 : DLL 签名状态：没有签名（不影响一般目标）
  警告 : 本次在目标里创建了 2 个线程（ID：40844, 11076）
```

上面这些已实现的命令都支持 `--json`（结构化输出）和 `-v`（打印每一次系统接口调用）。退出码：`0` 成功，`1` 失败（含预检阻断），`2` 用法错误，`3` 命令尚未实现。

### 怎么读结果：验证级别

| 级别 | 含义 |
| --- | --- |
| L0 | 远程调用已返回。只说明线程跑完了，**不算成功** |
| L1 | 模块出现在目标的模块列表里，而且就是要注入的这个文件。到这一级才算成功 |
| L2 | DLL 导出了 `PyInjector_Ping`，远程调用返回了正确结果：入口点执行完，导出表可调用 |
| L3 | 观察期（默认 3 秒，`--settle` 可调）内目标存活 |

DLL 带握手导出时要求达到 L2；没有握手导出时 L2 显示为「不适用」，要求达到 L1。任何一级没到都判失败，报告写明停在哪一级。

### 注入失败时

失败不会被包装成成功。下面是一次真实失败的报告：被注入的模块依赖一个目标里找不到的 DLL。

```text
> pyinjector inject 36464 --dll C:\...\_psutil_windows.pyd
注入结果：失败（未验证）
  目标 : timeout.exe (pid 36464, 64 位)
  配方 : R1 CreateRemoteThread + LoadLibraryW
  耗时 : 59 ms
  步骤 :
  [ok] 诊断桩  目标侧报告的加载失败原因
  [!!] 配方 R1 CreateRemoteThread + LoadLibraryW  38.5 ms
  失败于 LoadLibraryW，错误码 126 (0x0000007E)：找不到模块
    详情 : LoadLibraryW 返回空
    原因 : DLL 的某个依赖在目标的搜索路径里找不到
    处置 : 用依赖检查定位缺失模块，注意 System32 与 SysWOW64 的区别
```

错误码不是猜的：加载失败发生在目标进程的远程线程里，工具会再派一个诊断桩到目标内取回那个线程的错误码。

| 报告里出现 | 含义 | 怎么办 |
| --- | --- | --- |
| 阻断：位数不符 | DLL 与目标的位数不一致 | 把 DLL 编译成目标位数的版本。64 位工具可以注入 32 位目标，但 DLL 本身必须与目标同位数 |
| 错误码 126 | 找不到模块：多半是 DLL 的某个依赖在目标里找不到 | 把依赖放到 DLL 同目录；32 位目标的系统目录是 `SysWOW64` |
| 错误码 5 | 拒绝访问：目标权限更高、工具未提权、目标受保护，或被安全软件拦截 | 以管理员身份重启工具；受保护进程不支持 |
| 错误码 577 | 被签名策略拒绝，或签名无效 | 这类目标在预检就会被拦下，见下文 |
| 错误码 87 | 进程已退出，PID 被复用 | 重新选择目标 |
| 远程线程在 N 秒内没有结束 | `DllMain` 里做了耗时的事，或卡在加载器锁上 | `DllMain` 里只做最轻的初始化，重活放到单独的函数里 |
| 验证停在 L1 | 加载函数返回了非空，模块却没有留在目标里 | 报告详情里有线程退出码、目标模块数等现场数据；用 `-v` 和 `inspect` 进一步查看 |

### 预检会拦下什么

预检（`check`，也是 `inject` 的第一步）只读取目标的信息，不往目标里写内存、不创建线程，只判断可行性。

- **直接拒绝，不可覆盖**：工具自身的进程；`System`、`csrss`、`services`、`winlogon`、`lsass` 等系统关键进程；受保护进程；已知安全软件的进程。
- **需要确认**：`explorer`、`dwm` 等桌面外壳进程，要加 `--confirm <进程名>`。
- **阻断**：位数不符；目标开启了「仅允许微软签名镜像」而 DLL 没有可信签名；目标已不存在；目标以挂起方式创建、加载器还没就绪。
- **警告**：DLL 已在目标中（再注入只会增加引用计数，`DllMain` 不会执行）；DLL 没有签名；依赖在搜索路径里找不到。

带签名策略的目标是一个有意的边界：

```text
> pyinjector launch target.exe --mitigation signature --dll probe.dll
已启动：pid 43336
  命令行: "samples/build/x64/Release/target.exe"
  策略  : 仅允许微软签名镜像
注入结果：失败（未验证）
  失败于 预检
    详情 : 目标开启了「仅允许微软签名镜像」，而该 DLL 的签名状态是「没有签名」；按项目方案 1.2 不规避该策略
```

### 预检做不到什么

- **依赖检查是静态估算**，按工具自己看到的搜索路径判断，读不到目标进程真实的环境变量。目标的环境与工具不同时会漏判：预检说可以，注入后报 126。真实原因以注入后取回的目标侧错误码为准。
- **挂起创建的进程枚举不到模块**，拿不到加载函数的地址，这类目标目前不能注入，会在预检明确说明原因。

## 安全边界

这个工具不做下面这些事，也不接受通过参数打开：

- 不做对抗安全产品的功能：直接系统调用或脱钩、绕过 EDR、绕过受保护进程或反作弊、从模块链里摘除 DLL、抹除 PE 头、对调试器隐藏线程。
- 不规避目标的代码完整性策略。目标是「仅允许微软签名镜像」而 DLL 不是时，所有配方一律拒绝。
- 不注入 .NET 托管程序集（那是 CLR 宿主机制，不是注入问题），不支持 ARM64 原生进程。
- 不做驱动、内核、持久化（IFEO、AppInit_DLLs、启动项）。

## 关于杀毒软件报毒

`OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread` 这条行为链是恶意软件的标准做法，安全软件对它敏感是正常的。本项目的态度是：

- **不加壳、不混淆、不做规避检测的功能**，注入逻辑全部是可读的 Python 源码，仓库里没有任何加壳或混淆过的可执行文件。
- **新工具暂不提供打包的可执行文件。** 单文件打包加 UPX 压缩是 PyInstaller 程序被误报的两大来源。
- **被拦截时工具会如实报告**：通常是打开进程或创建线程时返回错误 5，见上面的错误码表。工具不会换一种方式绕过去。
- 开发机上（Defender 实时防护开启）测试全程未被拦截。这只说明开发环境下的行为没被拦，不代表别的环境、更不代表打包后的程序不会被报毒。

如果是自己编译的靶场样例被拦截，可以只对 `samples/build/` 目录添加排除项。请不要为此关闭实时防护。

## 靶场与 SDK

`samples/` 里是一套用来测试的靶子，工具自己的端到端测试也用它：

| 文件 | 说明 |
| --- | --- |
| `target.exe` | 靶子进程，x64 与 x86 各一份。启动后打印 PID 与位数，每 2 秒一次心跳。参数：`--delay N`（先休眠 N 秒）、`--beats N`（心跳次数上限）、`--alertable`（创建一个可警醒等待的线程）、`--window`（创建带消息循环的窗口） |
| `probe.dll` | 探针 DLL，使用下面的 SDK，导出 `PyInjector_Ping` |
| `sdk/pyinjector_sdk.h` | 给你自己的 DLL 用的单头文件约定，C 与 C++ 都可用 |

给自己写的 DLL 加一个握手导出，工具就能多做一层验证（L2），证明 DLL 的入口点执行完、导出表可以调用：

```c
#include "pyinjector_sdk.h"

uint32_t PyInjector_Ping(uint32_t challenge)
{
    return challenge ^ PYINJECTOR_PING_MAGIC;
}
```

这些导出都是可选的。`PyInjector_Ping` 用于 L2 握手；`PyInjector_Log` 已经接上日志通道（`pyinjector log`）；`PyInjector_OnInject` / `PyInjector_OnEject` 还没有被调用。

编译靶场需要 CMake 和 Visual Studio 的「使用 C++ 的桌面开发」组件：

```bash
python tools/build_samples.py            # x64 与 x86 都编译
```

产物在 `samples/build/<x64|x86>/Release/`。用启动器带一个缓解策略启动靶子再注入：

```bash
pyinjector launch samples\build\x64\Release\target.exe --mitigation acg --dll samples\build\x64\Release\probe.dll
```

`--mitigation` 可选：`extension_point`、`acg`、`cfg`、`signature`、`font_disable`、`image_load_no_remote`、`image_load_no_low_label`、`image_load_prefer_system32`。

## 命令一览

| 命令 | 状态 | 作用 |
| --- | --- | --- |
| `doctor` | 可用 | 自检：工具位数、权限、系统版本、必需接口能否解析 |
| `list` | 可用 | 列出进程：PID、位数、会话、路径、可注入性 |
| `inspect` | 可用 | 目标画像：位数、完整性、保护级别、缓解策略、已加载模块 |
| `check` | 可用 | 预检：阻断项、警告项、可用配方 |
| `inject` | 可用 | 注入，给出分级验证的报告 |
| `eject` | 可用 | 卸载：远程调用 `FreeLibrary`，再核对模块确实消失 |
| `launch` | 可用 | 启动目标，可加缓解策略或挂起创建，可随即注入 |
| `history` | 可用 | 查看注入历史；`--replay <DLL 路径或目标名>` 显示那条记录的完整报告 |
| `call` | 可用 | 远程调用目标内 DLL 的导出函数（整数、`s:` UTF-16、`a:` ANSI 字符串） |
| `log` | 可用 | 跟踪 DLL 写到日志通道的日志（`--timeout` 限时） |
| `watch` | 可用 | 等待某个进程出现后自动注入 |
| `gui` | 可用 | 打开新的图形界面 |

历史记录保存在 `%APPDATA%\py-dll-injector\history.jsonl`。

## 已知限制

- **反射式注入（R11）未实现**：需要 DLL 自带可用的反射加载器。项目尝试写过示例加载器，但它在导入解析阶段崩溃；更重要的是 Defender 把这类自映射样例判为木马并阻止读取，与本项目「低误报」的目标直接冲突。所以这个配方暂时不提供，也不会在预检里出现。
- **崩溃归因只到退出码**：能给出「访问冲突 / 栈溢出 / DLL 初始化失败」等含义，但没有查询 WER 事件、也没有定位到故障模块与偏移。
- **手动映射（R10）** 拒绝带 TLS 回调的 DLL 与开启 CFG 的目标。
- **32 位打包** 还没有验证：本机没有 32 位 Python；32 位工具本身（用 32 位 Python 运行）也未实测。
- **跨位数**：R5（APC）、R8（钩子）、R6（Early Bird）不支持 64 位工具注入 32 位目标，预检会说明原因。

## 项目结构

```text
py_dll_injector/          注入内核与命令行
  winapi/                 系统接口绑定（按名称解析，取不到时不影响其他功能）
  primitives.py           原语：远程内存、远程线程、函数地址、模块枚举
  recipes/                注入配方，每个配方一个文件
  pipeline.py             预检 → 执行 → 验证 → 诊断 → 清理
  report.py  log.py       报告模型与日志
  guard.py  diagnose.py   护栏与错误码决策树
  launcher.py  shellcode.py  history.py  cli.py
  pipe.py  remote.py  mapper.py  recommend.py  gui.py
samples/                  靶场源码与 SDK
tools/build_samples.py    编译靶场
tests/unit  tests/e2e     单元测试与真实注入的端到端测试
dll_injector_gui.py       兼容入口（等价于 pyinjector gui）
```

## 开发与测试

```bash
python -m pip install -e ".[dev]"

python -m ruff check .                     # 风格检查
python -m pytest tests/unit                # 单元测试
python tools/build_samples.py              # 端到端测试要用到靶场样例

# 端到端测试会做真实的注入，只作用于测试自己启动的子进程；默认跳过
set PYINJECTOR_E2E=1 && python -m pytest tests/e2e      # 命令提示符
$env:PYINJECTOR_E2E="1"; python -m pytest tests/e2e     # PowerShell
```

## 持续集成

[![CI](https://github.com/Wyl-cmd/py-dll-injector/actions/workflows/ci.yml/badge.svg)](https://github.com/Wyl-cmd/py-dll-injector/actions/workflows/ci.yml)

每次推送在 GitHub 的 Windows 运行器（Windows Server 2025）上跑三类检查：

- 风格检查（ruff，固定版本）；
- Python 3.9 / 3.11 / 3.13 各自的单元测试；
- 编译靶场样例后做真实注入的端到端测试，最后跑一次自检。

## 图形界面

```bash
pyinjector gui              # 打开界面
pyinjector gui --pid 1234   # 打开并预选目标
```

界面分六个区域：进程列表（PID、位数、路径）、DLL 选择、预检与配方、执行、结果、日志。
预检、注入、卸载都在后台线程执行，注入期间窗口仍然可以操作。

`dll_injector_gui.py` 现在只是一个兼容入口（等价于 `pyinjector gui`）。最早的旧版界面
是一个独立实现，代码审查发现的问题记录在 [项目方案.md](项目方案.md) 第 2 节；它已经被
新界面取代，旧版的问题不再存在——现在界面和命令行走的是同一个内核。

## 文档

- [项目方案.md](项目方案.md)：完整的方案与实施记录，包括实测结论、被推翻的假设、各阶段进度。理解这个项目为什么这样设计，从这里开始。
- [项目描述.md](项目描述.md)、[技术详解.txt](技术详解.txt)：旧版图形界面的说明文档。其中关于注入方法的描述对应旧实现，与上面列出的实际情况有出入，将在阶段 7 修订。

## 常见问题

**为什么需要管理员权限？**
系统进程和其他用户的进程受 Windows 安全机制保护，打开它们需要更高的权限。列出进程和预检不需要管理员；注入时如果报错误 5，再以管理员身份重启工具。

**为什么注入失败？**
先看报告停在哪一级、错误码是多少，对照上面的错误码表。最常见的原因是 DLL 与目标位数不一致、依赖缺失、目标权限更高。

**怎么确认 DLL 与目标的位数一致？**
`pyinjector list` 和 `inspect` 会显示目标的位数，`check` 会在位数不一致时直接阻断。32 位的 DLL 只能注入 32 位进程，64 位的只能注入 64 位进程。

**预检说可以注入，为什么还是失败了？**
预检是静态估算，看不到目标进程真实的环境。最常见的是依赖缺失（错误 126）：DLL 的某个依赖在目标里找不到。以注入后报告里的目标侧错误码为准。

**注入成功后目标崩溃了？**
观察期内目标退出会被判为失败。常见原因是 `DllMain` 里做了重活，或者 DLL 假设了目标进程里并不存在的东西。先用靶场样例排除工具本身的问题，再检查 DLL。

**目标被挂起创建了，为什么不能注入？**
挂起创建的进程还没有建立模块链，枚举不到模块，也就拿不到加载函数的地址。恢复进程后再注入；工具会在预检明确说明，不会误判成成功。

## 安全与法律注意事项

1. **合法使用**：本工具仅用于学习研究和合法的软件测试，请勿用于非法用途或未经授权的系统修改。只对你有权操作的进程使用。
2. **管理员权限**：某些操作需要管理员权限，请在确有必要时以管理员身份运行。
3. **系统稳定**：向系统关键进程注入 DLL 可能导致系统不稳定或崩溃。工具的护栏会拒绝已知的系统关键进程，但护栏不是万能的。
4. **数据保护**：注入操作前请确保已备份重要数据。
5. **DLL 来源**：请确保注入的 DLL 文件来源可靠。

## 许可证

本项目采用 MIT 许可证，见 [LICENSE](LICENSE)。请在遵守相关法律法规的前提下使用本工具。

## 免责声明

- 本工具仅用于学习和研究目的，作者不对使用本工具可能造成的任何损失或法律责任负责。使用本工具即表示您同意自行承担所有风险和责任。
- QQ交流群：1154539255（没有手段估计进不去，因为被腾讯制裁了）
- 二群：521292550

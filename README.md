# cpp-compdb-hdr-guard (`chg`) — 中文说明

离线、零外部依赖的 **C++20** `compile_commands.json`、编译标志/ABI 一致性与 `#include` 依赖图安全/卫生审计工具，支持 **OASIS SARIF v2.1.0**、JSON 与 Markdown 输出。

## 项目背景与参考资料

受《[Porting TypeScript 7's type checker to C++20 in eight days](https://kenn.io/blog/building-tspp/)》中大型 C++20 代码库构建与头文件治理实践启发，本工具面向本地与 CI 流水线，提供轻量、可复现、无网络依赖的编译数据库与头文件依赖静态检查能力。

已验证的规范与官方文档参考（以下链接均实测返回 HTTP 200）：

- 编译数据库与构建系统：[LLVM JSON Compilation Database](https://clang.llvm.org/docs/JSONCompilationDatabase.html)、[CMake `CMAKE_EXPORT_COMPILE_COMMANDS`](https://cmake.org/cmake/help/latest/variable/CMAKE_EXPORT_COMPILE_COMMANDS.html)
- 序列化与报告规范：[RFC 8259 (JSON)](https://www.rfc-editor.org/rfc/rfc8259)、[OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)、[SARIF 2.1.0 JSON Schema](https://json.schemastore.org/sarif-2.1.0.json)
- C++ 语言与预处理规范：[cppreference `#include`](https://en.cppreference.com/w/cpp/preprocessor/include)、[cppreference String Literals](https://en.cppreference.com/w/cpp/language/string_literal)
- 编译器安全与告警选项：[GCC Instrumentation Options](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html)、[GCC Warning Options](https://gcc.gnu.org/onlinedocs/gcc/Warning-Options.html)、[MSVC `/GS`](https://learn.microsoft.com/en-us/cpp/build/reference/gs-buffer-security-check)、[MSVC `/guard:cf`](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard)、[MSVC `/sdl`](https://learn.microsoft.com/en-us/cpp/build/reference/sdl-enable-additional-security-checks)
- 弱点分类参考：[CWE-22](https://cwe.mitre.org/data/definitions/22.html)、[CWE-78](https://cwe.mitre.org/data/definitions/78.html)、[CWE-400](https://cwe.mitre.org/data/definitions/400.html)、[CWE-426](https://cwe.mitre.org/data/definitions/426.html)、[CWE-427](https://cwe.mitre.org/data/definitions/427.html)、[CWE-674](https://cwe.mitre.org/data/definitions/674.html)、[CWE-693](https://cwe.mitre.org/data/definitions/693.html)、[CWE-710](https://cwe.mitre.org/data/definitions/710.html)

## 复用标准与精简实现边界

- **复用既有规范与标准**：严格遵循 RFC 8259（拒绝重复键、尾随 token、尾随逗号、前导零、未转义控制字符、BOM 与非法 UTF-8/孤立代理项）、LLVM JSON Compilation Database 字段规范、OASIS SARIF v2.1.0 输出格式以及经典 Tarjan 强连通分量（SCC）迭代算法。
- **纯 C++20 标准库胶水层（0 第三方依赖）**：
  - `src/json.{hpp,cpp}`：有界 RFC 8259 JSON 解析与序列化（默认上限 32 MiB、最大嵌套深度 64）。
  - `src/lexer.{hpp,cpp}`：词法感知的 C/C++ `#include` 与头文件保护宏扫描器（跳过 `//`、`/* */`、字符串/字符字面量、数字分隔符、`R"delim(...)delim"` 原始字符串，折叠 `\` 续行）；同时实现兼容 POSIX 与 Windows 引号/反斜杠规则的 `command` 字符串分词器与 shell 元字符检测。
  - `src/compdb.{hpp,cpp}`：LLVM 编译数据库解析、路径归一化、GCC/Clang/MSVC 编译标志与 ABI 特征提取。
  - `src/graph.{hpp,cpp}`：纯迭代 Tarjan SCC 环检测与基于位集合的传递包含数/最大深度计算（无递归，避免审计器自身触发 CWE-674）。
  - `src/auditor.{hpp,cpp}`：12 条确定性规则执行、`scan-headers`、`graph`、`diff-compdb` 与自包含 `demo` 编排。
  - `src/report.{hpp,cpp}`：JSON、Markdown 与 OASIS SARIF v2.1.0 输出。
  - `src/main.cpp`：命令行参数解析与退出码映射。

## 规则一览 (`CHG001..CHG012`)

| 规则 ID | 严重级别 | 说明 |
| --- | --- | --- |
| `CHG001` | `error` | `#include` 使用绝对路径或 `..` 越界穿越项目根目录（CWE-22） |
| `CHG002` | `error` | 不可信、空值、相对 `.`/`..` 或临时目录头文件搜索路径（`-I.`、`-I..`、`/I.`、空 `-I`、`/tmp`、`/var/tmp`、`C:\Temp` 等，CWE-426/427） |
| `CHG003` | `error` | 迭代 Tarjan SCC 检测到循环 `#include` 依赖环（CWE-674） |
| `CHG004` | `error` | 不同编译单元间存在 C++ 标准或 ABI 标志冲突（`-std=`/`/std:`、`/MT` vs `/MD`、`_ITERATOR_DEBUG_LEVEL`、`_GLIBCXX_USE_CXX11_ABI`、RTTI、异常模式） |
| `CHG005` | `warning` | 头文件缺少 `#pragma once` 或平衡覆盖全文件的 `#ifndef/#define`（及 `#if !defined`）保护宏 |
| `CHG006` | `warning` | 传递包含数量或包含深度超过策略阈值（默认 `max_transitive_includes=20`、`max_include_depth=8`） |
| `CHG007` | `error` | 违反策略 `forbidden_edges` 定义的跨层 `#include` 架构边界（需通过 `--policy` 传入） |
| `CHG008` | `warning` | 缺少推荐编译器加固标志（GCC/Clang：`-fstack-protector-strong`、`-D_FORTIFY_SOURCE`、`-fPIE`；MSVC：`/GS`、`/guard:cf`、`/DYNAMICBASE`、`/NXCOMPAT`、`/sdl`；可通过 `require_hardening` 关闭） |
| `CHG009` | `warning` | 启用告警屏蔽/风险诊断标志（`-w`、`-Wno-all`、`-Wno-error`、`-Wno-format-security`、`/w`、`/W0`、`/wdXXXX`）或 `-O0`/`/Od` 与 `-DNDEBUG` 同用 |
| `CHG010` | `warning` | 重复编译单元条目、磁盘源文件缺失（除非 `allow_missing_sources: true`）或 `output` 目标文件冲突 |
| `CHG011` | `warning` | 不安全链接器 RPATH（`.`、`..`、`$ORIGIN/..`、临时目录等）或 `command` 中的 shell 元字符（反引号、`$(`、未加引号的 `;`/`|`/`&`/`>`/`<`/换行，CWE-426/78） |
| `CHG012` | `note` | `#include` 含反斜杠 `\` 或与磁盘真实文件名大小写不一致（在 Windows 大小写不敏感文件系统上隐藏 Linux CI 破坏风险） |

## 退出码与 CLI 用法

退出码约定：`0` = 干净/成功，`2` = 发现 `error` 级别问题、`--strict` 下存在发现或 `diff-compdb` 回归，`1` = 参数错误、I/O 失败或畸形 JSON。

```text
chg --version
chg rules [--format json|text]
chg audit <compile_commands.json> [--root <dir>] [--policy <policy.json>] [--format json|md|sarif] [--strict]
chg scan-headers <dir> [--root <dir>] [--policy <policy.json>] [--format json|md|sarif] [--strict]
chg graph <compile_commands.json|dir> [--root <dir>] [--format json]
chg diff-compdb <base.json> <candidate.json> [--root <dir>] [--policy <policy.json>] [--format json|md] [--strict]
chg demo [--format json]
```

## 构建与测试

### Windows (MSVC + Ninja)

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure -V
```

### Linux / CI (GCC / Clang + ASan/UBSan)

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCHG_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure -V
```

## 本机实测验证结果

- **工具链**：MSVC `19.44.35230.0`（VS 2022 Build Tools `17.14.47`，Windows SDK `10.0.26100.0`）、CMake `4.4.4`、Ninja `1.13.2`、C++20 `/W4 /permissive- /utf-8 /EHsc` —— **0 警告，0 错误**。
- **CTest**：`2/2` 通过（100%，总耗时 `1.16s`）：
  - `chg_unit_tests`：`passed=110 failed=0`（`0.31s`，含 5000 节点深链防栈溢出测试）
  - `chg_cli_smoke`：`passed=24 failed=0`（`0.82s`）
- **CLI 冒烟检查**：
  - `chg --version` → `chg 0.1.0`（退出码 `0`）
  - `chg rules --format json` / `text` → 12 条规则（退出码 `0`）
  - `chg demo --format json` → 退出码 `0`，`all_passed=true`，`clean=0`，`vuln=25`，`rules_hit=12`，`temp_cleaned=true`
  - `chg audit examples/clean/compile_commands.json --policy examples/policy.json --format json --strict` → 退出码 `0`，`total=0`（`tu_count=2`、`headers_scanned=2`）
  - `chg audit examples/vulnerable/compile_commands.json --policy examples/policy.json --format json --strict` → 退出码 `2`，`total=28`（`error=11`、`warning=15`、`note=2`，`max_depth=10`、`cycles=1`，命中全部 12 条规则：`CHG001=2 CHG002=3 CHG003=1 CHG004=4 CHG005=1 CHG006=2 CHG007=1 CHG008=4 CHG009=2 CHG010=3 CHG011=3 CHG012=2`）
  - `chg audit examples/vulnerable/compile_commands.json --format json`（不传 `--policy`）→ 退出码 `2`，`total=27`，命中除策略驱动规则 `CHG007` 外的全部 11 条规则
  - `chg audit examples/vulnerable/compile_commands.json --policy examples/policy.json --format sarif --strict` → 退出码 `2`，SARIF `2.1.0`（`rules=12`、`results=28`）
  - `chg audit examples/vulnerable/compile_commands.json --policy examples/policy.json --format md` → 退出码 `2`（39 行）
  - `chg scan-headers examples/vulnerable --policy examples/policy.json --format json --strict` → 退出码 `2`，`total=9`（`headers_scanned=15`）
  - `chg graph examples/vulnerable/compile_commands.json --format json` → 退出码 `0`（`nodes=17`、`edges=16`、`cycles=1`、`max_depth=10`、`max_transitive_includes=15`）
  - `chg diff-compdb examples/clean/compile_commands.json examples/vulnerable/compile_commands.json --policy examples/policy.json --format json --strict` → 退出码 `2`，`verdict=regressed`（`new=28`、`resolved=0`、`abi_drift=1`）
  - 缺失文件与重复键畸形 JSON → 退出码 `1`

## 已知限制

- 本地验证环境为 Windows MSVC，**未在本机安装 GCC/Clang**；`-Wall -Wextra -Wpedantic -Werror` 与 ASan/UBSan 仅在 `.github/workflows/ci.yml` 中配置，尚未声明远端 CI 通过状态。
- `#include` 扫描基于词法级预处理解析，**不执行完整宏展开**，因此 `#include MY_HEADER_MACRO` 等动态宏包含不会被静态解析。
- 编译器内置系统头文件路径（如编译器默认隐式搜索路径）不纳入项目图与 `CHG005`/`CHG006` 统计。
- `CHG007` 依赖用户通过 `--policy` 显式提供 `forbidden_edges` 规则；无策略文件时仅执行其余 11 条规则。
- `CHG002` 与 `CHG011` 基于启发式路径/标志匹配，复杂自定义构建脚本包装器（如 `ccache` / `sccache` / `cmake -E env`）未展开内层命令行。
- `diff-compdb` 对 `compile_commands.json` 路径名归一化后按 `(rule_id, file, line, message)` 对比；若重命名源文件或调整行号，可能同时出现 `new` 与 `resolved`。

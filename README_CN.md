# Xenoid

**一条命令，启动持久化、全栈一致的 ARM64 Android 运行时，面向测试、自动化与 AI Agent。**
Apple Silicon macOS / Linux ARM64 原生 `arm64-v8a` · 无 x86 指令翻译 · 内置零依赖 Web Workbench 与标准 MCP。

[English](README.md) · [快速开始](#快速开始) · [已知问题](KNOWN-ISSUES.md) · [工程技术笔记](docs/notes/README.md) · [更新日志](CHANGELOG_CN.md) · [参与贡献](CONTRIBUTING.md)

---

```bash
./xenoid setup && ./xenoid init --country US && ./xenoid up && ./xenoid console
```

`./xenoid up` 是唯一的生产收敛入口。返回成功即代表容器运行时、控制 daemon、设备与位置画像、内核保护层、持久化存储和已配置服务全部就绪并通过实时验收。部分就绪一律判失败；不受支持的宿主、归属不明的资源和过期产物均 fail-closed 拒绝。

## 核心能力一览

| 维度 | Xenoid 提供的能力 |
| --- | --- |
| **运行时与机型** | 持久化 Android 13（默认）、15、16（`64only`），内置 **14 套硬件原型**（Pixel 6–9、Nothing Phone 1、Fairphone 5、Xperia 10 VI） |
| **收敛与群控** | 内容寻址 artifact 与镜像、崩溃安全快照、单命令数据克隆、有界并发多实例 fleet 编排 |
| **流媒体与工作台** | 端侧 H.264/Opus 实时推流（静态画面重连 ~3 ms）、WebSocket 低延迟触控/键盘、无常驻 `AccessibilityService` 的 selector 自动化 |
| **身份与 HAL 一致性** | 独立国家/SIM/运营商/APN/LTE 小区画像、原位 `device regenerate`（不重建容器）、按 SoC 隔离的遥测（`google_gs` / `qcom_sm`）、触控联动 IMU，以及 Camera2/Audio/GNSS/Fingerprint/Widevine DRM/KeyMint v4 AIDL HAL |
| **网络与安全检查** | fail-closed 全局透明代理（SOCKS5/HTTP(S)/Clash/订阅）、宿主机零残留 PCAP 与 `tc netem` 弱网整形、可逆系统 CA、带完整清理验证的 opt-in Frida |
| **AI Agent 与控制面** | 标准 MCP（`stdio` + Streamable HTTP `2025-06-18` / `2025-03-26`，24+1 领域工具）、token-gated loopback `rootd`（无应用可见 `su`、零端内 UI）以及默认镜像内置 microG |

Frida 只用于显式检查，不进入正常生产启动。凭据、代理源、keybox、Google 二进制、设备采集和运行时状态只保留在本机，不进入版本库。

## 安全限制

KeyMint 在软件中执行，不提供硬件密钥保管、Play Integrity 或 Google 设备认证。当前的包装根材料不是实例独有的秘密，不应依赖它保护敏感应用密钥。冷启动密钥恢复，以及配置变更后的启动期授权约束，仍需进一步验证。`up` 和 `doctor` 成功只证明运行时就绪，不证明这些安全保证成立。

硬件原型目录描述的是配置画像，不代表每款机型已在所有宿主上完成验收。ISA 不兼容或运行时前置条件缺失时，必须保留失败，不能为通过测试而绕过限制。

## 要求

### Apple Silicon macOS

- Apple Silicon Mac
- macOS 与 Homebrew
- Python 3.9 或更高版本
- 至少 8 GiB 可分配内存

### Linux ARM64

- Ubuntu 22.04 或 24.04 ARM64
- Docker Engine
- root 或 sudo 权限
- 支持 `binder_linux`/binderfs 的内核

Xenoid 只支持一条生产架构：ARM64 主机运行 64 位 Android 13、15 或 16（`64only`）。ARMv8.2 原型在 Apple Silicon 与 Linux ARM64 上原生同构运行；ARMv9 原型默认要求支持 SVE2 的 Linux ARM64 宿主（除非显式传入 `--allow-isa-mismatch`）。x86 与 32 位 Android 不在兼容范围内。

## 快速开始

`./xenoid init` 自动探测 macOS（`colima-docker`）或 Linux ARM64（`linux-docker`），`./xenoid setup` 实时流式安装宿主机运行时依赖（源码编译时再加 `--with-build-tools`）：

```bash
./xenoid setup
./xenoid init --country US
./xenoid up
./xenoid console
```

交互终端默认输出易读的状态卡片、对齐表格与实时进度；管道、脚本以及 `--json` 模式 100% 保持标准机器 JSON 输出。

每个实例只执行一次 `init`。后续 `up` 会复用健康的 artifact、镜像、存储和容器。

## 常用操作

本节只覆盖日常高频子集。完整命令与子命令清单见[命令参考](docs/commands.md)。

### 运行时

```bash
./xenoid up
./xenoid up --dry-run
./xenoid up --skip-build
./xenoid status
./xenoid doctor --require-runtime
./xenoid logs
./xenoid bugreport --out /tmp/xenoid-bugreport.zip
./xenoid view
./xenoid stop
./xenoid adb shell getprop ro.product.model
```

`--dry-run` 只观察，不修改。`--skip-build` 仍会校验源码、工具、artifact record、输出和镜像身份；缺失或过期时直接失败，不会编译。

### 实例

```bash
./xenoid instance list
./xenoid instance create phone-a --archetype pixel-7-pro-a15 --country US
./xenoid instance create phone-qcom --archetype nothing-phone-1 --country GB --no-google-services
./xenoid instance clone phone-a phone-b --snapshot clean-baseline
./xenoid --instance phone-a up
./xenoid instance delete phone-a --dry-run
./xenoid instance delete phone-a
```

未指定 `--instance` 时选择 `default`。`delete` 会不可逆地销毁该实例的
Android 用户数据，并释放其容器、数据卷、Docker 网络、端口和 registry 租约；共享的
运行时镜像与引擎宿主机保护层会被保留。`--dry-run` 只报告计划，不执行删除。

### 设备与位置身份

```bash
./xenoid location list
./xenoid location set US
./xenoid location status --check

./xenoid device collect --out /tmp/device-profile.json
./xenoid device apply examples/fingerprints/pixel-raven-android13.json
./xenoid device regenerate
```

`device regenerate` 在运行中的运行时上原位轮换设备、SIM、启动、存储、Google 与应用身份——一次软重启，不重建容器——同时保留用户数据与已安装应用。默认 `offline-seeded` 模式会禁用 microG check-in（`cloudMessaging=unsupported`）；传入 `--google-identity-mode online-checkin` 可在联网/代理就绪时获取新的服务端 GSF ID 并保留 FCM 能力。

### 全局代理

```bash
./xenoid proxy set --prompt
./xenoid proxy on
./xenoid proxy status --check
./xenoid proxy off

chmod 600 /path/to/proxy-source
./xenoid proxy set /path/to/proxy-source --no-ipv6
```

秘密不应出现在命令参数中。代理失败时保持 quarantine，不会静默恢复直连。

### Xenoid Workbench、快照、群控与调试检查

```bash
# 启动 Xenoid Workbench（自动打开浏览器，并通过 stdin 安全复制临时会话 Token 到剪贴板）
./xenoid console --instance default

# 快速截图、无痕 UI 选择器、快照与带数据克隆
./xenoid screenshot --out /tmp/screen.png
./xenoid ui dump
./xenoid snapshot create clean-baseline
./xenoid instance clone default phone-b --snapshot clean-baseline
./xenoid fleet status --all --concurrency 4

# 开发者调试与宿主机零残留网络整形
./xenoid app list --third-party
./xenoid logcat --package com.example.app --lines 200
./xenoid net-shape profile lte-poor

# 宿主机零残留 PCAP 抓包、可逆系统 CA 与按需 Frida 清理
./xenoid capture start --bpf "tcp port 443"
./xenoid capture stop --out /tmp/trace.pcap
./xenoid inspect ca-install /path/to/ca.pem
./xenoid frida install && ./xenoid frida start --random-port
./xenoid inspect cleanup
```

### Root、应用与相机

```bash
./xenoid root status
./xenoid root exec id

./xenoid app install /path/to/app.apk
./xenoid app launch com.example.app/.MainActivity
./xenoid input tap 540 1800

./xenoid camera set photo /path/to/image.png
./xenoid camera status --check
```

### Google 服务

新实例默认使用 `microg` release `microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0`；仅在创建时通过 `init --no-google-services` 显式关闭。第一次 `up` 会安全获取并校验固定资产；原理和手工导入备用命令见[运维文档](docs/operations.md#google-play-services-default)。


### 标准 MCP、远端服务、构建与验证

```bash
./xenoid mcp config
./xenoid mcp serve
./xenoid service token create --name agent --all-instances --scope read --scope control
./xenoid service serve --bind 127.0.0.1 --port 8765

./xenoid maint build all
./scripts/verify.sh --fresh
./xenoid maint package-release --version 0.9.6
./xenoid maint verify-release dist/release/xenoid-0.9.6.tar.gz
```

## 文档与治理

| 文档 | 内容 |
| --- | --- |
| [KNOWN-ISSUES.md](KNOWN-ISSUES.md) | 硬件/ISA/内核支持矩阵、Android 16 与 KeyMint 限制、Phonesky 回滚及故障上报流程 |
| [docs/commands.md](docs/commands.md) | 完整 CLI 命令与 `maint` 维护子命令参考 |
| [docs/architecture.md](docs/architecture.md) | 系统分层、收敛日志、daemon API、HAL、全局代理与环境隐藏契约 |
| [docs/operations.md](docs/operations.md) | macOS Colima / Linux ARM 部署、存储扩容与压缩、GMS 与远端 Docker 引擎 |
| [docs/build.md](docs/build.md) | 25 个构建目标、内容寻址镜像、验证 DAG 与确定性发布链 |
| [docs/notes/README.md](docs/notes/README.md) | BuildKit 缓存失真、Android 16 `memfd`、属性对齐与镜像身份等硬核根因分析笔记 |
| [docs/mcp-tools.md](docs/mcp-tools.md) / [docs/remote-service.md](docs/remote-service.md) | 标准 MCP 工具 schema、Streamable HTTP 鉴权、作用域与 Workbench 部署 |
| [CONTRIBUTING.md](CONTRIBUTING.md) / [SECURITY.md](SECURITY.md) / [TRADEMARKS.md](TRADEMARKS.md) | DCO 签署、SPDX 许可边界、安全漏洞披露与品牌/包名规范 |

参数以各命令的 `--help` 输出为准。提交问题前请先查阅 [KNOWN-ISSUES.md](KNOWN-ISSUES.md)，并通过 `./xenoid bugreport` 附上脱敏诊断包。

## 许可证

Xenoid 原创源码采用 `GPL-3.0-or-later`。路径级例外与第三方条款见 [NOTICE](NOTICE)，其覆盖范围继续以对应许可证为准。依据 GPL-3.0 第 7(e) 条的商标与包名条款见 [TRADEMARKS.md](TRADEMARKS.md)。

## 致谢

Xenoid 建立在可靠的上游工作之上。贡献应归于真正完成它的人：

- [Android Open Source Project](https://source.android.com/)
- [redroid](https://github.com/remote-android/redroid-doc)
- [microG](https://microg.org/)
- [LineageOS for microG](https://github.com/lineageos4microg)
- [MindTheGapps](https://gitlab.com/MindTheGapps/vendor_gapps)
- [TEESimulator](https://github.com/JingMatrix/TEESimulator)
- [Frida](https://frida.re/)

第三方组件继续遵循各自的许可证。

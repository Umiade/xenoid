# 更新日志

[English](CHANGELOG.md)

Xenoid 的所有重要变更都记录在此。格式遵循
[Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)；发布标签为
`xenoid-<版本号>`，daemon 的 `versionCode` 计算规则为
`major * 10000 + minor * 100 + patch`。

## [0.9.6] - 2026-12-14

### 变更

- 通过 `RuntimeImageBuilder.lookup_boot_compatible()` 统一 `up`、`start`、
  rootfs 操作与 Google 状态校验的镜像复用判据，消除版本号递增或仅更新
  `daemon` 时 `inputSha256` 与 `bootInputSha256` 分裂导致的故障。
- 移除 `backend.py` 中绕过构造器的 `object.__new__(ArtifactBuilder)` /
  `object.__new__(RuntimeImageBuilder)` 捷径，改为显式 `read_only=True`
  构造，并将 `TMPDIR`、`DOCKER_HOST`、`DOCKER_CONTEXT`、`COLIMA_PROFILE`、
  `XENOID_DOCKER_CONTEXT` 移出构建产物身份哈希。
- 收敛镜像构建与静态门禁对宿主 OS/Docker/Python 小版本补丁的过度绑定，在
  `GateRunner` 增加基于文件 stat 的摘要缓存，并删除 `ensure_runtime_image`
  重复反查、`SharedProtectionManager.ensure()` 重复 `inputs()` 探测、产物
  解析后重复 `observe_convergence()` 与死代码。

### 修复

- 修复 `google_services_status()` 未将已观测 `desired_runtime` 透传给
  `_container_effective_image_identity()` 导致的版本就地热升后
  `google_binding_not_ready` 失败。
- 确保 `observe_convergence()` 对 `location-identity.json` 严格只读；首启
  中断但 `storage.source == "fresh"` 时允许平滑补建 Google 绑定；产物缓存
  变更时自动清理无破坏性锁定的过期收敛日志；数据集升级时按需淘汰未引用的
  历史缓存国家画像而非直接锁死读取。

## [0.9.5] - 2026-12-14

### 新增

- 新增 Android 13、15、16（`64only`）多版本镜像适配与 14 个机型及系统版本组合：覆盖
  Android 13/15/16 的 Google Pixel 6/6 Pro/7/7 Pro、高通骁龙类原生机型
  （`nothing-phone-1`、`fairphone-5`、`xperia-10-vi`），以及受宿主 SVE2 门禁保护的
  ARMv9 旗舰（`pixel-8-pro-a15`、`pixel-9-pro-a16`，支持 `--allow-isa-mismatch`
  显式覆盖）。同步引入按实例隔离的 eBPF `uname` 塑形、独立 Widevine DRM AIDL HAL
  （`drmHal`）、兼容 API 33–36 的 KeyMint v4 AIDL 服务、API 34+ AIDL Radio v1 HAL
  （`xenoid-radio-config`）、16 KiB ELF 页对齐、面向 A13/A15/A16 的符号/结构级原生
  与框架补丁器、`DisplayControl`/`ScreenCapture` 流媒体桥接，以及按命名空间隔离的
  `google_gs`/`qcom_sm` 内核遥测、UFS 挂载源与 sysfs/属性隐藏。
- Web Console 体验与低延迟交互全面重构：
  - `StreamHub` 新增有界最新关键帧与 GOP 缓存（静态画面重连/切页首帧降至 ~3 ms）、
    `MediaCodec` 低延迟编码提示、daemon `streamPool` 扩至 6 worker，并在 daemon 与
    WebSocket 流/输入 socket 上全面启用 `TCP_NODELAY`。
  - 前端触控接入实时 WebSocket `pointerDown`/`pointerMove`/`pointerUp` 类 `scrcpy`
    推流，支持滚轮平滑滚动、右键返回、中键主页、画布聚焦直接键盘/粘贴输入，并基于
    `/v1/instances` 物理屏幕尺寸做按比例精确映射。
  - 新增统一屏幕舞台状态层（连接中、等待首帧、自动退避重连、收敛中、已停机、错误
    重试与 JPEG 切换），已知运行实例开屏不再阻塞于 `xenoid_status`，补齐暗色原生下拉
    框与 Fleet / 各 Tab 一致加载态。

### 变更

- 精简 CLI 命令面（运维命令收敛至 `maint`、TTY 默认人类可读输出并支持 `--json` /
  `--format`、零配置 `init`/`up`），收敛 MCP v1.0 标准工具集（`xenoid_device`、
  `xenoid_app`、`xenoid_input`、`xenoid_network`、`xenoid_inspect`、`xenoid_snapshot`），
  移除设备端可见 UI 强化 daemon 隐匿性，并打通多机型 CPU/SoC/GPU/传感器/显示/存储
  画像一致性。

### 修复

- 修复 `xenoid-zygote` 合成 `prop_info` 记录对齐问题并拦截 `__system_property_read`，
  解决部分应用（含 TikTok）直接读取合成属性记录导致的崩溃。
- 多实例归属检查分批读取 Docker 清单，不再因输出过长而误报归属不明；容器缺失或归属
  重复时仍拒绝操作。
- `doctor` 的终端输出区分证据不全、跳过检查和全部通过；JSON 结果与退出码不变。
- 图形与框架共享内存完整脱离 `/dev/ashmem` 依赖：gralloc 使用固定大小且内容可写的
  `memfd`，Android 16 在 `post-fs-data` 启用 `sys.use_memfd=true`，并由
  `xenoid_kmod` 在 `do_vfs_ioctl` 上（含 ARM64 32 位返回值符号扩展）为内核挂载的
  `SB_KERNMOUNT` 匿名 `memfd` 合成 `ASHMEM_GET_SIZE` 大小查询，保障 Linux 6.8+
  宿主上 `ApplicationSharedMemory` 正常起机。
- Android 15/16 无线服务（由 `xenoid-radio-config` 统一承载 6 组 AIDL Radio v1
  接口）同步调制解调器电源、UICC 应用、注册与数据连接状态，发布画像更新与链路恢复
  通知，对不支持的 SIM 锁与能力协商明确返回错误，并在 API 34+ 保留原版
  `telephony-common.jar` 以维持磁盘 `boot.oat` 映射完整性。
- KeyMint HAL（`xenoid-keymint`）新增每实例持久化的 `0600` 128-bit 随机根 KEK
  种子（`.km_seed`，基于 `hidepid=2` 安全的 `/proc/self` 兼容存量 `persistent.sqlite`
  旧盘零种子）与跨重启启动状态持久化（`.km_boot`），使二次冷启在 daemon 连通前即可
  同时解密启动后密钥与首次冷启早期合成密码密钥；同步锁存重放 `earlyBootEnded` /
  `MODULE_HASH`，并以进程级账本跨配置重载与密钥升级严格执行 `MAX_USES_PER_BOOT`。
- UI 层级采集初始化新版 Android 无障碍 API 所需的主 Looper，避免一次性辅助进程崩溃。
- Android 16 的 netd 保留原有服务配置，仅补充启动期 BPF map 检查所需的 `BPF` 权限，
  不开放宿主机的非特权 BPF。

## [0.9.4] - 2026-12-12

### 新增

- 新增 `gpu_mode`、DRM render node、60/120 Hz、CPU、内存、共享内存与 PID 限制配置。
  Linux DRM 使用 redroid host 渲染器，请求设备不存在时 fail closed；macOS 保持
  guest 渲染。应用 GLES/Vulkan 查询呈现一致的 Mali-G78 身份，同时保留真实
  渲染器与 feature 能力。
- 新增动态 Tensor 中断/内存/电池/温度 telemetry、触控联动 IMU、Raven
  audio/GNSS/fingerprint HAL、Camera2 自动对焦/FULL metadata 及对应硬件
  feature 声明；这些组件统一进入内容寻址 artifact 与运行时镜像发布路径。

- 新增设备端 H.264/Opus DEX 流媒体、认证截图、有界 XNDS 分发和零依赖浏览器
  控制台。控制台在现有 remote service 终止 RFC 6455，执行 read/control/admin
  scope，支持 fleet 视图、触控/按键/文本输入、selector 自动化和有界上传。
  已认证 WebSocket 流运行在独立流池中（默认 32 路）并支持被动 ping/pong 保活，
  Web UI 默认提供 `16` 并发 / `600 req/min`（MCP-only 维持 `8` / `120`），通过
  `/v1/instances` 下发限额与 `/v1/fleet/status` 批量遥测，并在刷新与握手进行中的
  密度/搜索切换时就地复用 tile 与流。
- 控制面反检测加固：在 `AppsFilterImpl`/`ComputerEngine` 中对 `appId >= 10000`
  过滤 `dev.xenoid.daemon`、移出 `LAUNCHER` 并改用 `specialUse` 前台服务，去品牌化
  `init.gs101.rc`/`libril-gs101.so`/`/mnt/vendor/persist_staging`，内核 `filldir64`
  拦截原始 `getdents64` 枚举，完整执行 `dev.xenoid.hide/v1` 策略，支持预种单次启动
  收敛、Phonesky v3 签名谱系兼容与 `rollback-store`，以及 `--google-identity-mode online-checkin`。
- 新增崩溃安全实例快照、数据克隆（认证 proxy-state adoption 与固定 operation ID
  身份轮换）、有界 fleet 编排，以及签名事务 OTA（备份、LiveAcceptance、回滚和
  恢复对象保留）。

- 新增开发与研究工作流：结构化应用管理、有界/流式 logcat、forward/reverse
  ADB 与 JDWP 会话、宿主网络整形、确定性 CI instrumentation（JUnit/失败产物）、
  engine-host PCAP、可逆系统 CA overlay，以及 opt-in Frida 会话（持久清理、完整
  运行时重启和宿主状态重放）。

- `proxy set|import|subscribe --no-ipv6`：面向无 IPv6 出口节点的纯 IPv4
  代理模式。`ipv6Allowed` 标志端到端持久化（宿主 CLI、daemon 状态存储、
  agent、引擎）；引擎不再发布 IPv6 监听器，设备 IPv6 流量先计量再在
  任何重定向或上行路径之前丢弃，数据面证明要求 IPv6 被封死而非可用，
  语义与既有 `--no-udp` 一致。默认仍为双栈；已持久化的配置按允许
  IPv6 解码。

### 修复

- 多个本地 Colima 引擎并存时，运行时、快照、保护、代理、存储与 preflight
  的宿主操作不再串到当前 profile；配置的 Docker context 会固定对应的
  Colima profile，已初始化实例的 `build all` 与 `up` 使用同一引擎 context。
- zygote seccomp 边界在既有 `getpriority` 之外同时封闭
  `setpriority(PRIO_USER, …)` 活跃 UID 探测，普通与隔离应用均返回 `ESRCH`，
  进程及进程组的优先级操作保持可用。
- 自动化等待任务真正完成并传播动作与脚本失败；删除失败后通过正则执行器
  重放操作的路径，设备端 30 秒超时后停止并释放 WebView。宿主执行通过
  stdin 传递认证凭据，缺少 Node.js 时明确失败，不再把静态计划当作执行结果。
  JSON 响应正确保留控制字符与结构化结果。
- 删除现有测试与门禁中仅检查源码字符串、AST 接线、文档措辞和重复实现
  的断言；保留行为、协议、产物、持久性及真实运行时检查。
- macOS 安装流程独立安装并注册 Homebrew Buildx，不再隐式依赖 Docker
  Desktop 的插件；校验插件可用性，并将安装时的引擎操作固定到 Colima。
  preflight 不再将 binderfs 探测不可用误报为内核模块缺失。
- Gradle daemon 构建与运行时镜像 APK 校验复用现有 SDK 路径发现逻辑，
  无需依赖当前 shell 的环境变量。镜像输入不可观测时拒绝继续，不再创建
  未绑定镜像的复用计划；输入恢复可观测或发生变化后执行受保护的重规划。
- 保留的收敛计划恢复前重新校验重启后丢失的容器、控制面与共享保护就绪
  状态。安全重规划沿用已提交的 boot-seed 文件系统标识；无法证明的目标
  仍保留 journal 并拒绝继续。低层 `start` 不再绕过待完成的收敛 journal。
- rootfs 构建成功后先清理本次调用的解包工作区，再关闭失败清理 trap，
  避免正常构建持续遗留解包目录。磁盘维护文档区分逻辑容量与实际分配，
  不再建议无界零填充或未经校验就替换磁盘文件。
- 代理重启恢复按引擎协议接受最多 1 MiB 的 ownership ledger，不再被
  64 KiB 读取限制阻断；结构性 hook 跨配置 generation 保持稳定，避免
  重复规则与回滚记录累积，读写端统一大小和资源数量上限且不丢弃记录。

- 实例的 `network_dns_servers` 配置现在真正生效于 Android 数据面。蜂窝
  配置文件的 `dataCall.dnses` 携带该列表，daemon 每次开机通过
  `net.dns1`/`net.dns2` 发布并重建数据呼叫，位置校验回读实际的
  `LinkProperties` DNS。此前该值只写入 Docker 的 `--dns`，而在 Android
  挂载命名空间内不可见，vendor RIL 始终回退到 `1.1.1.1`/`8.8.8.8`。
  宿主机观测在缓存配置的 DNS 列表与实例配置漂移时开启待处理位置事务，
  已有实例在下一次 `./xenoid up` 时自动收敛（容器重建一次）。
- 全栈性能、稳定性与存储回收优化：并发化宿主收敛、`LiveAcceptance` 与
  Google Services 观测，新增持久化产物摘要缓存与 daemon HTTP Keep-Alive
  连接池；新增显式 fail-closed `./xenoid gc` 磁盘回收命令；优化内核 eBPF/kmod
  热路径并提升 kretprobe `maxactive`；彻底消除 daemon JDWP 空转与 ART
  `Os.open` FD 泄漏；优化 `xenoid-sensorshal` 空载零唤醒与流媒体背压/原生 HAL
  锁安全，全程保持安全隐匿基线不变。

## [0.9.3] - 2026-10-12

围绕收敛、恢复路径与引擎宿主机的可靠性加固，并恢复宿主机 Python 3.9
兼容性。

### 新增

- `xenoid --instance <name> delete`：不可逆地删除指定实例并释放其
  占用的引擎资源。命令会停止并移除自有容器，删除自有数据卷和 Docker 网络，
  执行代理清理，然后移除私有控制状态、实例配置和 operator registry 租约
  （slot、宿主机端口、网段、路由表）。任何引擎资源的 ownership 标签与租约
  不一致时都会在删除前失败关闭；共享运行时镜像与引擎宿主机保护层始终保留；
  各步骤幂等，中断后可重试；`--dry-run` 只报告计划不做修改。

### 修复

- 所有宿主机入口在官方 Python 3.9 解释器上恢复可导入、可运行；新增
  契约门固定该下限。
- 外部容器重启后，`xenoid up` 会自愈控制面（root helper、adbd 端口、
  daemon bootstrap、代理 epoch），不再在验收阶段失败；此时
  `xenoid status` 报告 `control_plane_restart_required`。
- 只读命令与 MCP/远程读工具不再顺带重启 root helper 或执行 bootstrap；
  恢复统一由显式 `xenoid up` 完成。
- `xenoid delete` 在引擎不可达时失败关闭，不再遗留无主数据卷。
- 身份轮换恢复路径不再因 receipt 读取抖动触发第二次擦除 SSAID 的
  重启；活动区定位读回失败时会重新打开真正的恢复事务，不再空转到
  失败。
- 代理期望状态可从崩溃残留的临时文件/空 control 文件恢复（此前只能
  手工清理）；daemon 设置页的"清除代理"按钮恢复可用。
- 修复相机 HAL flush/close 的锁顺序死锁。
- 引擎宿主机内核模块不再探测 `security_getprocattr` 调度函数：在 6.8
  内核上，容器进程读取 `/proc/self/attr/apparmor/*` 可能触发宿主机
  崩溃；SELinux 标签合成行为不变。模块在低于 5.12 的内核上拒绝构建。
- 保护层暂时不可观测时收敛 journal 不再被丢弃；有界子进程运行器对
  stdin 大数据量与孤儿孙进程场景也能按截止时间退出。
- 设备级 `android_id` 改为经 SettingsProvider 写入并做 fail-closed
  读回校验。

### 移除

- `xenoid-ssaid` helper：它以文本方式重写 secure settings 存储，而该
  文件在 Android 13 上是二进制 XML。SettingsProvider 现在是唯一写入方，
  运行时冒烟同时验证 app 级 SSAID 存储不受影响。

## [0.9.2] - 2026-09-18

原地运行时设备身份轮换。`xenoid device regenerate` 不再重建容器：它在
运行的运行时上提交固定的身份目标，由宿主机驱动一次软重启，并在替换后
的 daemon 健康后通过 microG 原位轮换 Google 身份，最后以 fail-closed 的
逐项读回验证每个因子。容器、数据卷、用户数据、已安装应用、keystore
状态以及位置国家/运营商全部保留。

### 新增

- 运行时镜像 payload 校验：`buildx` 导出 `image.tar` 后，构建器回放
  镜像层，把 Dockerfile 每条 `COPY` 规则产生的 payload 目标文件与
  `context-manifest.json` 中记录的摘要比对，任何分歧都以
  `runtime_image_payload_mismatch` 失败。BuildKit 本地 context/blob 缓存
  在同尺寸、仅内容变化的 payload 上静默复用旧字节的问题（已实际观测到）
  再也无法发布内容与记录不一致的镜像。
  回放还会按 OCI 描述符校验每个压缩层 blob 的摘要，接受合法的 `./`
  根记录，在目标祖先被非目录节点替换时清除其全部后代，并对层数、
  成员数与解压字节量实施预算限制及截止时间/取消检查。校验合约版本
  混入 `inputSha256`，合约变更前生成的内容标签永不再被复用。
- 进程内 Widevine DRM 身份：`xenoid-zygote` 预加载提供合成的 `IDrm`
  工厂（`android::DrmUtils::MakeDrm` 是 `libmediadrm.so` 中可拦截的
  导出跨 DSO 符号），因此每个应用进程里的 Java `MediaDrm` 与 NDK
  `AMediaDrm_*` 调用都解析到同一实现。它报告 vendor `Google`、描述
  `Widevine CDM`、algorithms、`securityLevel=L1`，并且每次调用都从
  专用暂存系统属性读取 `deviceUniqueId`（同时镜像到画像文件），因此无需
  用户空间重启即可轮换。这只是身份观测面：DRM 播放与授权仍不支持，
  `drm` 能力依旧为 `unsupported`。`persist.xenoid.drm.id` 没有显式的
  `property_contexts` 映射，继承基础策略的默认属性标签。`ci-full` 的 DRM
  门禁会临时构建、安装并移除未跟踪的普通应用探针，校验 Java/NDK 一致性
  与逐调用轮换，最后恢复原属性。

### 变更

- `xenoid device regenerate` 完全在运行时完成。它在严格的
  `dev.xenoid.device-regenerate/v3` 日志中一次性发布每个固定目标
  （GAID 是下文说明的后置条件例外；阶段为 `prepared`、`staged`、
  `props_committed`、`settings_committed`、`radio_committed`、
  `storage_identity_committed`、`soft_rebooted`、`google_reset`、
  `verified`、`committed`），保留命令名及向后兼容的嵌套
  `regeneration` 对象；直接成功与崩溃恢复清理统一返回规范的顶层 v3
  结果，并报告 `runtimeOnly=true` / `containerRecreated=false`。
  轮换因子：设备级 `ANDROID_ID`；每应用 SSAID（删除
  `settings_ssaid.xml`，由 Android 重建）；`Build.SERIAL` /
  `ro.serialno` / `ro.boot.serialno`；
  `boot_id`；IMEI/IMEISV；SIM 身份（IMSI、ICCID、MSISDN、LTE 小区，
  通过 SIM epoch 轮换）；`/data` 的 `statfs` `f_fsid`；蓝牙地址；设备名称
  与网络主机名；GAID 与 GSF Android ID（通过 microG 轮换，不清除任何
  Google 包，也不运行网络签到）；以及 DRM `deviceUniqueId`。型号、指纹与
  构建属性保持不变。
- Google 身份轮换完全在运行中的 microG 上完成。一个正十进制 GSF
  Android ID 由轮换事务与已提交的 Google 绑定确定性派生。GmsCore 强制
  停止期间会原子关闭 microG 签到，把该精确目标离线写入 `checkin.xml`、
  `gservices.db` 与暂存画像；绝不启动 `CheckinService`，也不发起或等待
  网络签到。该 `googleIdentityMode=offline-seeded` 策略使轮换后的实例
  不再支持 FCM 注册或投递；Google 状态把 `cloudMessaging` 报告为
  `unsupported`，证据为 `offline-checkin-disabled`，并将其从该实例必需
  的运行时能力中移除。
  GAID 明确不是固定日志目标。daemon 调用
  `IAdvertisingIdService.resetAdvertisingId`（Binder transaction 3）并关闭
  全局 LAT（transaction 4），只接受非零且不同于事务前观测值的应用可见
  GAID。返回的 SHA-256 摘要只是观测证据，不是目标；固定 microG 的
  `MemoryAdvertisingIdConfiguration` 没有 setter，因此 microG 服务或
  进程日后重建时仍可能再次生成 GAID。fail-closed 校验要求两项身份都与
  事务前不同，且 GSF 摘要等于其固定目标。provider 为 `none` 时跳过；
  已配置的非 microG provider 以 unsupported 失败。该阶段必须位于软重启
  之后，因为 zygote/GmsCore 重启会重建内存中的广告 ID 状态。
- 软重启由宿主机通过令牌门控的 rootd 路径驱动：先重启 `rild` 与
  `zygote`，`keystore2` 仅在替换后的 `system_server`/PackageManager
  就绪后重启，避免持有失效 binder 句柄，保持密钥证明绑定。就绪判定是
  真实的 `sys.boot_completed` 清除→置位跃迁加 daemon 健康检查。
- 日志固定原始容器 ID/epoch。`up` 只能启动并恢复该同一个已停止的
  `--restart=no` 容器，最终逐项读回会拒绝任何容器替换。rootd 仅在删除
  SSAID 并发出 RIL/zygote 重启请求后写入回执，从而区分本次受控软重启与
  无关的 `system_server` 或容器重启。
- 蓝牙身份改为写入 Android 13 用户 0 的 `Settings.Secure`
  `bluetooth_address` 与 `bluetooth_addr_valid`。生成的主机名以私有文件
  暂存，并与显示运行时状态一起在普通容器重启后重新应用。
- `/data` 的 `f_fsid` 现在是运行时输入：可写的内核模块参数喂给
  `vfs_statfs` 整形，同一值镜像到 shim/zygote 暂存文件，kmod、shim、
  zygote 与裸 `statfs` 系统调用四处一致。磁盘上的 ext4 UUID 对应用不再
  可见。
- 旧版 v1/v2 轮换日志仍会被识别，但不再可恢复：以
  `device_regeneration_legacy_pending` 失败；恢复方式是删除记录的旧日志
  文件后重新执行 `device regenerate`。
- daemon 构建为 `versionName 0.9.2` / `versionCode 902`。

### 移除

- `/proc/sys/kernel/random/uuid` 的 overlay 伪造（固定的内核熵源本身就
  是异常）；`randomUuid` 已从身份模型中删除。
- 离线 ext4 UUID 轮换：`scripts/rotate-storage-identity.sh`、存储轮换
  后端路径，以及 `rotationTargetUuid` / `rotationTargetRootfsUuid` 状态
  字段。实例存储 schema v5 升级会透明丢弃普通 v3/v4 记录中的空旧字段，
  但保留崩溃窗口证据：任何有效的非空旧轮换目标都会以
  `storage_legacy_rotation_pending` fail-closed，并保持原状态文件逐字节不变。
- 重建容器的轮换路径与 `device regenerate --restart-legacy-transaction`
  逃生参数。
- `device regenerate --skip-build`；轮换现在必须针对现有已校验产物执行
  运行时收敛预检。`up --skip-build` 仍然受支持。

### 修复

- microG 运行时门禁现在在 provider-managed 与 offline-seeded 两种模式下
  都检查固定 GmsCore 实际运行的 `com.google.android.gms` 进程；用户空间
  重启后不再等待并不存在的 `:persistent` 进程。
- Google 签名策略校验改为验证正在运行的受管容器实际使用的镜像（不可变
  镜像 ID 加固定的 Google 标签），不再使用针对当前完整源码树选出的
  运行时镜像；因此仅 daemon 的在线更新不会再仅仅因为无关的当前镜像
  输入没有新构建镜像而以 `google_services_runtime_not_ready` 失败。
- 普通 `up` 在 `container_created` 后崩溃恢复时，会启动日志固定的同一个
  容器并校验记录的两项运行时镜像摘要标签；不再要求收敛日志并未保存的
  镜像 ID 字段。
- 原生 DRM 桥接在重复读取 Widevine 身份前会清空字节向量，并把非
  Widevine 的密钥与加密操作委托回系统实现；因此同一事务中的合成身份
  保持稳定，同时保留 ClearKey 原生行为。
- overlay 的 apply、cleanup 与 revert 现在都会卸载旧部署遗留的
  `/proc/sys/kernel/random/uuid` bind mount。
- 新初始化实例首次 `up` 不再以 `storage_identity_mismatch` 失败：fresh
  存储 pending 记录现在携带收敛日志固定的 data UUID（rootfs 固定值在
  initialize 动作处强制执行），使 boot-seed 目标、已提交记录与恢复校验
  三者一致。此前新镜像会静默生成不一致的 UUID，每次恢复都失败关闭。
- 重生成恢复现在对引擎重启安全：在没有运行时活跃时恢复日志固定的共享
  保护部署（记录在日志的 before-state 中），并在补水（rehydrate）前重新
  执行 bootstrap/rootd 配置与单用户检查；事务期间源码树变更会以
  inputs-changed 失败关闭。恢复时的无线旋转在写入 LocationStateStore
  之前先校验日志固定的 profile digest，包括已轮换重试路径。
- 容器启动后的 `f_fsid` 重发布现在先等待 ext4 `/data` pivot 挂载完成再判定
  暂存叶子，快速的 `docker exec` 不会再读到 pivot 前的外层 `/data` 而使
  内核参数保持为零。netns 排他性证明现在枚举引擎上的全部容器，而非仅
  带标签的容器。
- 已记录的软重启完成后用户空间再次发生重启（zygote 崩溃）不再触发第二次
  破坏性 zygote 重启与 SSAID 重清；已记录的回执加完成纪元证明恰好一次。
- `up --dry-run` 在日志判定期间同样持有实例操作锁；无关的变更操作遇到
  legacy/畸形日志会得到规范 v3 错误信封而非裸身份错误；MCP/远程的
  `xenoid_up` 在执行器前会启动冷引擎主机，`xenoid_up_plan` 对挂起的重生成
  日志返回与真实运行一致的规范 v3 dry-run 信封。
- 新实例现在会在普通身份收敛期间播种持久化的合成 Widevine
  `deviceUniqueId`，不再在首次重生成前报告 Widevine unsupported。
- GMS 缺失（provider 为 `none` 或包被移除）时，Google 身份自愈不再无限
  重试：该面按终止处理；瞬时 rootd/服务丢失仍保留有限去重退避。
- 原生 DRM 桥接对照真实 Android 13 IDrm ABI 的修正：真实工厂桥接接受
  与原生工厂一致的部分后端 `-ENODEV` initCheck（使本 HIDL-only 客户机上的
  ClearKey 委托可用）；`requiresSecureDecoder` 按 `const char*` 读取 mime
  （已对照客户机 `DrmHal` 签名验证），不再崩溃；HDCP 与安全级别改用从 1
  开始的 framework 枚举（`HDCP_V2_2=5`、`HW_SECURE_ALL=5`）；
  `getKeyRequest` 委托 trampoline 现在按 AAPCS 转发经栈传递的第九个参数，
  ClearKey 密钥请求不再返回 `unknown key request type`。DRM 冒烟中的
  ClearKey 断言已对齐平台真实契约：枚举与密钥流程经委托可用；lazy HAL
  随温度变化的静态支持查询、未实现的 `removeKeys`、vendor/description
  属性读取，以及按设计拒绝 `ERROR_DRM_CANNOT_HANDLE` 的直接
  CryptoSession 算法设置，均按原生平台行为容忍。

### 已知问题

- Phonesky 自更新：Play Store 可能按自身节奏把固定的 Phonesky 种子
  （30.4.17）自更新到更新版本，与轮换无关——`device regenerate` 既不清除
  也不启动 Phonesky，不会触发该更新。更新包使用的 Google 证书与固定种子
  的签名谱系不同，组件校验会拒绝它，`up` 随之以
  `google_services_runtime_not_ready` 失败。恢复方法：`pm uninstall
  com.android.vending` 将商店回滚到已校验的出厂种子。

## [0.9.1] - 2026-09-18

首个对当前运行时状态的版本化记录。除版本号基础设施本身外无行为变化。

基线：唯一生产入口 `./xenoid up` 负责收敛 redroid `64only` Android 13
ARM64 运行时、令牌门控的 daemon、Raven（Pixel 6 Pro）设备画像、各保护层
（属性区、overlay 挂载、内核模块、eBPF、servicemanager 拦截、zygote
预加载）、存储及已配置服务。设备身份在 framework API、系统属性、文件、
服务、HAL、procfs、sysfs 与裸系统调用等所有观测面保持一致。
`xenoid device regenerate` 通过重建容器来轮换身份。Google 服务由内置
microG 提供；不支持 DRM 播放与授权。Frida 仍是显式启用的检查能力，
绝不进入正常生产启动流程。

### 新增

- 版本号基础设施：`./xenoid --version` 输出共享包版本；daemon 构建为
  `versionName 0.9.1` / `versionCode 901`。
- `version-contract` CI 门禁，保证四处版本字符串、按公式计算的
  versionCode 与两份更新日志始终一致。
- 本双语更新日志，并已从两份 README 链接。

### 变更

- `xenoid-service` 改为上报共享包版本，不再使用硬编码字符串。

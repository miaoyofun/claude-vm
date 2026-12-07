<p align="center">
  <img src="./apps/desktop/public/logo.svg" width="96" height="96" alt="Claude-VM Logo" />
</p>

# Claude-VM

**Claude-VM** 是一款面向 **Claude Desktop / Claude Code / 独立反检测浏览器** 的 Apple 极简风多环境硬件级隔离控制台，支持在 macOS（Lima 轻量 Linux VM 真内核隔离）、Windows（独立反检测窗口 / WSL2 / 远程加密 VPS）与 Linux 原生 `netns`（提供 `.deb` / `.AppImage` / `.tar.gz` 发行包）上运行完全解耦的多账号环境。

## 客户端下载（最新已发布安装包 `v0.2.0`）

前往 [**GitHub Releases (最新已发布安装包 v0.2.0)**](https://github.com/miaoyofun/claude-vm/releases/tag/v0.2.0) 直接下载对应平台安装包（客户端内置基于 `SHA256SUMS.txt` 强校验、免 macOS Quarantine 隔离属性的应用内一键自更新器，同时支持通过 `pnpm run package:release` 本地构建各平台安装包）：

| 平台与架构 | 安装包下载 | 说明 |
| --- | --- | --- |
| **macOS（Apple Silicon `arm64`）** | [Claude-VM-0.2.0-macOS-arm64.dmg](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/Claude-VM-0.2.0-macOS-arm64.dmg) | 适用于 M1 / M2 / M3 / M4 系列 Mac，拖入 `Applications` 即可使用 |
| **macOS（Intel `x64`）** | [Claude-VM-0.2.0-macOS-x64.dmg](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/Claude-VM-0.2.0-macOS-x64.dmg) | 适用于 Intel 芯片 Mac |
| **Windows 10 / 11（`x64` 安装版）** | [Claude-VM-0.2.0-Windows-x64-Setup.exe](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/Claude-VM-0.2.0-Windows-x64-Setup.exe) | NSIS 向导安装器（免管理员权限，自动创建桌面与开始菜单快捷方式） |
| **Windows 10 / 11（`x64` 免安装便携版）** | [Claude-VM-0.2.0-Windows-x64-Portable.zip](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/Claude-VM-0.2.0-Windows-x64-Portable.zip) | 解压后双击 `Claude-VM.exe` 直接运行 |
| **Linux（Debian / Ubuntu `x64` `.deb`）** | [Claude-VM-0.2.0-Linux-x64.deb](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/Claude-VM-0.2.0-Linux-x64.deb) | 原生 `.deb` 安装包（自动注册桌面图标与 `claude-vm-desktop` 命令） |
| **Linux（通用便携版 `x64` `.tar.gz`）** | [Claude-VM-0.2.0-Linux-x64.tar.gz](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/Claude-VM-0.2.0-Linux-x64.tar.gz) | 解压后运行 `./Claude-VM` 即可启动（自带 Ubuntu 24.04+ 沙箱自适应） |
| **SHA-256 校验清单** | [SHA256SUMS.txt](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/SHA256SUMS.txt) | 各安装包 SHA-256 完整性校验值 |

> **首次打开提示**：由于开源安装包未附带商业硬件证书公证，macOS 首次打开如遇拦截可执行 `xattr -cr /Applications/Claude-VM.app`（或在「系统设置 → 隐私与安全性」中点击「仍要打开」；后续版本通过应用内自更新器升级时将自动校验 `SHA256SUMS.txt` 并实现免 Quarantine 覆盖更新）；Windows 首次运行如遇 SmartScreen 提示，点击「更多信息 → 仍要运行」即可。

## 零命令行首次运行配置向导与远程 VPS 一键部署

首次启动客户端时自动弹出 **「运行环境配置向导」**（且常驻左侧边栏，随时可重新唤起），无需手动打开终端或敲击任何 CLI 命令，4 步即可完成全套隔离运行环境初始化；同时内置 **一键 TOFU 远程 VPS SSH 自动部署向导**，支持首次连接主机指纹确认、自动上传自包含守护进程并固定（Pinning）TLS 证书指纹：

1. **步骤 1 · 宿主机虚拟化检测与 Lima / Debian 13 底座一键就绪**
   - 自动检测宿主机虚拟化与运行环境，支持 **一键自动下载并经 SHA-256 强校验安装官方 Lima `v2.3.0` 引擎**（纯 Node 安全解压落盘至 `<dataDir>/lima`，在 macOS Apple Silicon 原生 `vz` 与 Linux 上全程免 Homebrew、免终端、免 `sudo`）。
   - 提供可选的 **一键预热 Debian 13 隔离桌面底座（`claudedeck-base`）**，自动拉取官方云镜像并完成 Openbox / TigerVNC / Chromium / Fcitx5 / Claude Desktop / Claude Code 组件初始化（亦可直接跳过，首次启动环境时后台自动完成）；Windows 宿主机内置 `claude.ai` 独立反关联窗口零依赖即开即用，亦可通过一键 TOFU SSH 向导秒级接入远程 Linux VPS。
2. **步骤 2 · 官方 Mihomo 内核一键安装、本机代理发现与无损订阅定时刷新**
   - 内置供应链 SHA-256 锁定的 **官方 Mihomo `v1.19.10` 多协议内核一键自动安装**（免手动填写哈希值；HTTP / SOCKS5 节点亦可通过内置桥接器免内核即开即用）。
   - 支持 **一键扫描并导入本机 Clash / Surge 客户端配置**，或直接粘贴订阅链接、批量节点分享 URI 与 Clash YAML；支持解析 `Subscription-Userinfo` 订阅流量配额条与**两阶段槽位保留（2-Pass Slot Preservation）无损定时自动刷新**。
3. **步骤 3 · 免 Key 双端点中英双向翻译、零拷贝流式直通与双语历史伴侣**
   - 默认内置开箱即用的 **免 Key 双端点中英双向自动翻译**，覆盖独立反检测窗口、CLI 以及 **Guest VM 内 `Claude Desktop` 零拷贝实时流式输出翻译**，联动**分屏输出译文伴侣窗口**（支持 `Cmd/Ctrl+Shift+Y` 全局快捷键唤起）实时对照，自动保留代码块、文件路径与 CLI 参数。
   - 内置本地 `0600` 权限加密保护的**持久化中英双语历史记录**（支持全文检索与一键导出），并可按需切换 DeepSeek / OpenAI API 渠道（密钥经 `SecretVault` 加密落盘，所有翻译请求强制经由环境专属代理发出）。
4. **步骤 4 · 一键创建首个隔离环境并执行 Fail-Closed 出口核验**
   - 一键创建「本地 Linux 虚拟机桌面」、「`claude.ai` 独立反关联窗口」或「远程加密 VPS」环境，生成独立硬件与 GPU 指纹并通过专属代理端口实测锁定公网出口 IP、国家码与标准 IANA 时区，核验通过后即可立即启动。

## 核心安全与防关联特性（Hard Invariants & `v0.2.0` 架构能力）

1. **代理出口 `TZ`/`Locale` 强制对齐 + 持续出口漂移巡检（`EgressDriftWatchdog`）+ 同 IP 冲突熔断**
   - 每个环境启动或打开独立反检测窗口前，强制通过专属代理端口实测公网出口 IP，自动对齐标准 IANA 时区（如 `America/Los_Angeles`、`Europe/London`），同步注入容器 `TZ` / `/etc/timezone` / `/etc/localtime` 与独立窗口 CDP `Emulation.setTimezoneOverride`；默认锁定 `en_US.UTF-8` / `en-US`（支持显式 Opt-in `zh_CN.UTF-8` 模式），**绝不隐式继承宿主机时区或宿主机环境变量**。
   - **持续 `EgressDriftWatchdog` 与活跃环境同出口 IP 熔断器**：运行期后台持续巡检公网出口状态（支持 `strict-ip` 严格锁定与 `same-tz` 同时区容忍），一旦检测到出口 IP 漂移、时区突变或跨活跃环境出现 **`exitIp` 重复碰撞**，立即触发底层 Socket 级熔断器阻断会话连接；支持配置 **Fail-Closed 同时区备用节点自动故障转移（Same-TZ Standby Failover）**，仅在验证新节点同国家/同时区且无跨环境 IP 冲突后才无缝接管。
   - **全链路禁用 QUIC 与每环境加密 DoH DNS 劫持**：全局阻断 UDP QUIC 直连/旁路，强制将环境内 `:53` DNS 解析劫持至每环境专属 Mihomo 加密 DoH 上游，彻底消除本地 DNS 抢答与 WebRTC/UDP 泄漏。

2. **Lima 真内核隔离 + 一体化保活工作台与内嵌多标签浏览器 OAuth 全自动闭环 + 零黑边动态分辨率 VNC（`-308`）**
   - **Claude-Cage 风格保活工作台与统一运行账户 OAuth 闭环**：进入隔离环境后左侧栏直接提供**工作台总览、内嵌多标签反关联浏览器（默认 Google 搜索）、`Claude Desktop` 与 `Claude Code` 终端**四大保活视图（切换视图后台连接零中断，停止实例自动回收浏览器标签页）；环境内 `Claude Desktop` 与 `Claude Code` 统一在隔离工作账户下运行，通过 `xdg-open` / `$BROWSER` 劫持脚本与 40ms 持久推送通道实现 **亚 100ms 瞬时唤起侧边栏浏览器**，并在浏览器内自动拦截 `localhost` / `127.0.0.1` OAuth 回调及 `claude://` 协议安全转发回虚拟机对应命名空间完成登录交接（与宿主机 `localhost` 及宿主机 `Claude.app` 零交叉）。
   - **真内核、SMBIOS/DMI 掩码与 Guest Chromium MV3 策略注入**：在共享 `claudedeck-base`（Debian 13）底座上为每个环境分配独立 `/30` 子网、`netns` + `--pid` 命名空间、`nftables` 默认丢弃防火墙、独立持久化家目录（`/var/lib/claudedeck/<id>/homes/ws`）、脱敏 `/etc/passwd` & `/etc/subuid`、**SMBIOS/DMI 虚拟化特征掩码**，以及面向 Guest VM 内 Chromium 的 **Manifest V3 反检测扩展与托管策略（Managed Policy）自动注入**。
   - **零黑边动态分辨率自适应 VNC（RFC 6143 `ExtendedDesktopSize` `-308`）**：内置零外部依赖纯 TypeScript `RfbClient`，在拖拽缩放控制台或开启分屏译文伴侣窗时**实时动态调整 Guest 桌面分辨率（彻底消除分屏上下/左右黑边 Letterbox）**，同时支持无状态 `Hextile` 编码、指数退避自动重连、`XDND v5` 宿主机文件光标落点拖拽直传、Extended Clipboard 双向 UTF-8 剪贴板同步、2x Retina HiDPI 渲染、macOS 原生拼音直通与 `fcitx5-pinyin` 以及自动解锁 `GNOME Keyring`。
   - **受限 Guest 文件交换箱（Jailed File Outbox）、秒级快照与代理路由在线升级**：提供严格限制在 `Downloads` 与 `workspace` 根目录内的双向文件交换（控制台 UI 与 `claude-vm files/pull/push`，拒绝符号链接与敏感隐藏路径，拉取落盘强制 `0600` + SHA-256 完整性校验）、已停止环境基于 `cp --reflink=auto` 的秒级家目录快照创建与回滚（`claude-vm snapshot`），以及强制经由专属代理侧车路由的 Guest `Claude Desktop` / `Claude Code` 在线检测与热更新（`claude-vm upgrade-guest`）。

3. **全协议 Mihomo 代理核心 + 无损定时订阅自动刷新 + Fail-Closed 防泄露**
   - 支持智能识别 `ip:port:user:pass`、Clash/Mihomo YAML、Base64 订阅、Surge `.conf` 及 10 种代理协议（12+ 种分享链接前缀：`vless` Reality、`vmess`、`trojan`、`ss`/`shadowsocks`、`hysteria2`/`hy2`、`tuic`、`anytls`、`socks5`/`socks5h`、`http`/`https`、`ssh`），支持 2–5 跳 `dialer-proxy` 链式代理。
   - **无损定时订阅自动刷新**：支持按周期自动拉取机场订阅、解析 `Subscription-Userinfo` 已用/剩余流量进度条与重置时间，并通过 **2-Pass 槽位保留算法** 原地平滑更新节点凭据与延迟指标，确保已绑定环境的节点引用零断裂。
   - 默认路由强制为 `MATCH,REJECT`（零 `DIRECT` 回退）；代理密钥经系统级 `SecretVault`（macOS 本地 `0600` AAD `AES-256-GCM` / Windows DPAPI，`fsync` + `.bak` 容灾）加密存储。

4. **`HardwareGpuTuple` 硬件级反检测对齐 + 字体白名单与排版安全微扰 + 授权目录挂载**
   - **`MountGuard` 严格边界校验**：严禁挂载 `/`、`$HOME`、`$HOME/Library` 及任何隐藏敏感目录（`~/.ssh`、`~/.claude`、`~/.aws` 等），统一映射为中立路径 `/workspace/projects/<alias>`（严格执行 `readOnly` 只读挂载）。
   - **全执行上下文硬件一致性反检测**：每个环境独占 `persist:claudedeck-p-<id>` 分区，覆盖主文档、`srcdoc`/跨源 `iframe` 及嵌套 `Worker` / `SharedWorker` / `ServiceWorker`，提供 **`HardwareGpuTuple` WebGL2 / WebGPU / WebCodecs（含 AV1 硬件编解码支持矩阵）跨 API 硬件一致性对齐**、OS 标准字体白名单隔离、不破坏页面折行与布局计算的 **Layout-Safe `TextMetrics` / `DOMRect` 确定性微扰**、像素级一致的确定性 Canvas 噪点、UA-Reduction 规范冻结对齐与原生 `Function.prototype.toString` 掩码。

5. **被动 CDP 5h/7d 配额遥测 + 一键净室会话接力（Session Handoff）+ 存储与自更新闭环**
   - **被动 CDP 配额与限流自动遥测 + 一键净室会话接力**：自动被动采集 5 小时 / 7 天窗口配额百分比与限流冷却时间戳（`rateLimitedUntil`），驱动多账号均衡/优先级调度，并在账号触及限流阈值时支持 **一键净室会话接力（1-Click Clean-Room Session Handoff）** 将上下文摘要安全交接至下一个就绪环境。
   - **存储卫生管理与应用内安全自更新**：内置 Storage & Cache Hygiene 面板与 `claude-vm prune` 命令（Dry-Run 预览、严格跳过符号链接并保护凭据与会话存储），配合 `SHA256SUMS.txt` 强校验免 Quarantine 应用内自更新器，构成完整的桌面运维闭环。

## 工程结构

```text
claude-vm/
├── apps/
│   ├── desktop/          # Electron 45 (Chromium 156) + React 19 + Vite 保活工作台、内嵌多标签反检测浏览器 (WebContentsView + Guest OAuth 自动闭环)、内嵌 PTY 终端、动态分辨率 (-308) VNC、TOFU VPS 向导与自更新器
│   └── server/           # 远程 VPS 加密隧道宿主服务与自包含单文件守护进程 Bundle
├── packages/
│   ├── shared/           # Zod 契约、71 条 IPC 定义、MountGuard、EnvSanitizer、GeoLocale、ProxyLineParser、FleetAudit、BackupCrypto
│   ├── fingerprint/      # HardwareGpuTuple (WebGL2/WebGPU/WebCodecs AV1)、标准字体白名单与 TextMetrics/DOMRect 微扰、Chromium MV3 策略与 SMBIOS/DMI 掩码库
│   ├── proxy-core/       # 供应链锁定 Mihomo v1.19.10、DoH 劫持与禁 QUIC 编译、Subscription-Userinfo 2-Pass 无损刷新、Same-TZ 故障转移与流式双向翻译桥接
│   ├── tunnel/           # 自动重连 WSS + TLS DER SHA-256 证书锁定、受限项目文件桥接与鉴权 WsVncBridge
│   ├── runtime-driver/   # 纯 Node Lima v2.3.0 安装器、受限文件交换箱 (Downloads/workspace)、cp --reflink=auto 快照、Guest 在线升级、TOFU SSH 部署与 5h/7d 配额接力调度
│   └── cli/              # claude-vm CLI（list / audit / doctor / verify / translate / ask / shell / exec / files / pull / push / snapshot / upgrade-guest / prune / backup / inspect / dispatch）
├── guest/                # Debian 13 独立命名空间 + nftables + SMBIOS/MV3 策略注入 + 动态分辨率 Xvnc/XDND/IME + Claude Desktop 零拷贝流式输出捕获脚本
├── deploy/               # 远程 VPS Docker / Compose / 一键安全部署脚本
├── scripts/              # 真实 Electron 45 端到端沙箱与 71 通道冒烟测试 (smoke-electron.mjs) 及 macOS/Windows/Linux 跨平台打包脚本
└── docs/
    └── architecture-spec.md
```

## 快速开始

```bash
git clone https://github.com/miaoyofun/claude-vm.git
cd claude-vm

# 安装依赖
pnpm install

# 全量构建核心包、CLI、服务端与桌面端
pnpm run build

# 启动 Claude-VM 桌面客户端（macOS 自动构建并注册原生 Claude-VM.app）
pnpm run start
```

## 开发与质量门禁

```bash
# 全仓 TypeScript 严格类型检查
pnpm run typecheck

# ESLint 9 零警告静态检查
pnpm run lint

# 运行全套单元测试与集成测试
pnpm test

# 运行真实 Electron 45 端到端沙箱与反检测冒烟验证
pnpm run smoke

# 一键打包 macOS (.dmg)、Windows (Setup .exe + Portable .zip) 与 Linux (.deb + .AppImage + .tar.gz) 发行包
pnpm run package:release

# CLI 常用运维、受限文件交换、快照与 Guest 在线升级指令
pnpm --filter @claudedeck/cli exec node ./dist/cli.js doctor
pnpm --filter @claudedeck/cli exec node ./dist/cli.js verify --all --concurrency 3
pnpm --filter @claudedeck/cli exec node ./dist/cli.js files Alpha-US --root downloads
pnpm --filter @claudedeck/cli exec node ./dist/cli.js pull Alpha-US report.pdf --root downloads --out ./report.pdf
pnpm --filter @claudedeck/cli exec node ./dist/cli.js push Alpha-US ./spec.md --root workspace --name spec.md
pnpm --filter @claudedeck/cli exec node ./dist/cli.js snapshot create Alpha-US --label pre-upgrade
pnpm --filter @claudedeck/cli exec node ./dist/cli.js upgrade-guest --proxy-profile Alpha-US --check-only
pnpm --filter @claudedeck/cli exec node ./dist/cli.js prune --dry-run
pnpm --filter @claudedeck/cli exec node ./dist/cli.js backup export --out ./fleet.cdeck --passphrase-env CLAUDEDECK_BACKUP_PASS
```

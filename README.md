<p align="center">
  <img src="./apps/desktop/public/logo.svg" width="96" height="96" alt="Claude-VM Logo" />
</p>

# Claude-VM

**Claude-VM** 是一款面向 **Claude Desktop / Claude Code / 独立反检测浏览器** 的 Apple 极简风多环境硬件级隔离控制台，支持在 macOS（Lima 轻量 Linux VM 真内核隔离）、Windows（独立反检测窗口 / WSL2 / 远程加密 VPS）与 Linux 原生 `netns` 上运行完全解耦的多账号环境。

## 客户端下载（macOS & Windows）

前往 [**GitHub Releases (v0.1.7)**](https://github.com/miaoyofun/claude-vm/releases/tag/v0.1.7) 直接下载对应平台安装包：

| 平台与架构 | 安装包下载 | 说明 |
| --- | --- | --- |
| **macOS（Apple Silicon `arm64`）** | [Claude-VM-0.1.7-macOS-arm64.dmg](https://github.com/miaoyofun/claude-vm/releases/download/v0.1.7/Claude-VM-0.1.7-macOS-arm64.dmg) | 适用于 M1 / M2 / M3 / M4 系列 Mac，拖入 `Applications` 即可使用 |
| **macOS（Intel `x64`）** | [Claude-VM-0.1.7-macOS-x64.dmg](https://github.com/miaoyofun/claude-vm/releases/download/v0.1.7/Claude-VM-0.1.7-macOS-x64.dmg) | 适用于 Intel 芯片 Mac |
| **Windows 10 / 11（`x64` 安装版）** | [Claude-VM-0.1.7-Windows-x64-Setup.exe](https://github.com/miaoyofun/claude-vm/releases/download/v0.1.7/Claude-VM-0.1.7-Windows-x64-Setup.exe) | NSIS 向导安装器（免管理员权限，自动创建桌面与开始菜单快捷方式） |
| **Windows 10 / 11（`x64` 免安装便携版）** | [Claude-VM-0.1.7-Windows-x64-Portable.zip](https://github.com/miaoyofun/claude-vm/releases/download/v0.1.7/Claude-VM-0.1.7-Windows-x64-Portable.zip) | 解压后双击 `Claude-VM.exe` 直接运行 |
| **SHA-256 校验清单** | [SHA256SUMS.txt](https://github.com/miaoyofun/claude-vm/releases/download/v0.1.7/SHA256SUMS.txt) | 各安装包 SHA-256 完整性校验值 |

> **首次打开提示**：由于开源安装包未附带商业硬件证书公证，macOS 首次打开如遇拦截可执行 `xattr -cr /Applications/Claude-VM.app`（或在「系统设置 → 隐私与安全性」中点击「仍要打开」）；Windows 首次运行如遇 SmartScreen 提示，点击「更多信息 → 仍要运行」即可。

## 零命令行首次运行配置向导（`运行环境配置向导`）

首次启动客户端时自动弹出 **「运行环境配置向导」**（且常驻左侧边栏，随时可重新唤起），无需手动打开终端或敲击任何 CLI 命令，4 步即可完成全套隔离运行环境初始化：

1. **步骤 1 · 宿主机虚拟化检测与 Lima / Debian 13 底座一键就绪**
   - 自动检测宿主机虚拟化与运行环境，支持 **一键自动下载并经 SHA-256 强校验安装官方 Lima `v2.3.0` 引擎**（纯 Node 安全解压落盘至 `<dataDir>/lima`，在 macOS Apple Silicon 原生 `vz` 与 Linux 上全程免 Homebrew、免终端、免 `sudo`）。
   - 提供可选的 **一键预热 Debian 13 隔离桌面底座（`claudedeck-base`）**，自动拉取官方云镜像并完成 Openbox / TigerVNC / Chromium / Fcitx5 / Claude Desktop / Claude Code 组件初始化（亦可直接跳过，首次启动环境时后台自动完成）；Windows 宿主机内置 `claude.ai` 独立反关联窗口零依赖即开即用。
2. **步骤 2 · 官方 Mihomo 内核一键安装与本机代理自动发现**
   - 内置供应链 SHA-256 锁定的 **官方 Mihomo `v1.19.10` 多协议内核一键自动安装**（免手动填写哈希值；HTTP / SOCKS5 节点亦可通过内置桥接器免内核即开即用）。
   - 支持 **一键扫描并导入本机 Clash / Surge 客户端配置**，或直接粘贴订阅链接、批量节点分享 URI 与 Clash YAML。
3. **步骤 3 · 免 Key 双端点中英双向翻译与分屏译文伴侣窗**
   - 默认内置开箱即用的 **免 Key 双端点中英双向自动翻译**（输入中文自动译为英文发送、Claude 回复自动译为中文并联动**分屏输出译文伴侣窗口**实时对照，自动保留代码块、文件路径与 CLI 参数）。
   - 支持按需切换 DeepSeek / OpenAI API 渠道（密钥经系统级 `SecretVault` 加密落盘，且所有翻译请求强制经由环境专属代理发出）。
4. **步骤 4 · 一键创建首个隔离环境并执行 Fail-Closed 出口核验**
   - 一键创建「本地 Linux 虚拟机桌面」或「`claude.ai` 独立反关联窗口」环境，生成独立硬件指纹并通过专属代理端口实测锁定公网出口 IP、国家码与标准 IANA 时区，核验通过后即可立即启动。

## 核心安全与防关联特性（Hard Invariants）

1. **代理出口时区（`TZ`）与区域语言（`Locale`）强制自动对齐**
   - 每个环境启动或打开独立反检测窗口前，强制通过专属代理端口实测公网出口 IP，自动对齐标准 IANA 时区（如 `America/Los_Angeles`、`Europe/London`），同步注入容器 `TZ` / `/etc/timezone` / `/etc/localtime` 与独立窗口 CDP `Emulation.setTimezoneOverride`。
   - 默认锁定 `en_US.UTF-8` / `en-US`（支持显式 Opt-in `zh_CN.UTF-8` 模式与中英文双语控制台切换），**绝不隐式继承宿主机时区或宿主机环境变量**。
   - 出口不可达、国家码不匹配或时区异常时前置门禁直接阻断启动（Fail-Closed）；运行中环境自动锁定代理与区域绑定。

2. **Lima 轻量 Linux VM 真内核隔离 + 独立大窗口 VNC + 原生文件拖拽与中文输入法直通**
   - **真内核与身份隔离**：在共享 `claudedeck-base`（Debian 13）底座上为每个环境分配独立 `/30` 点对点子网、独立 `netns` + `--pid` 命名空间、`nftables` 默认丢弃防火墙、`:53` TCP/UDP DNS 透明隧道转发、每环境独立持久化家目录（`/var/lib/claudedeck/<id>/homes/{ws,br}`）、合成脱敏 `/etc/passwd` & `/etc/subuid` 以及 `0000` 框架路径遮蔽。
   - **原生桌面级交互体验**：内置零外部依赖纯 TypeScript RFC 6143 `RfbClient`（支持无状态 `Hextile` 压缩编码与指数退避断线自动重连、`VncAuth` DES 鉴权、**宿主机外部文件原生拖拽直传 VNC 桌面（`XDND v5` 协议光标落点投递与防覆盖安全落盘）**、RFB **Extended Clipboard** 双向 UTF-8 中文/Emoji 剪贴板同步、跨环境剪贴板防静默接力、2x Retina HiDPI 渲染、`1360×880` 独立放大窗口与全屏模式、macOS 原生拼音输入法直通及 Guest 内置 `fcitx5-pinyin`、持久化自动解锁 `GNOME Keyring` 免重登，并支持 VM / Lima Guest 缓存自动回收压缩）。

3. **全协议 Mihomo 代理核心 + 智能行识别 + Fail-Closed 防泄露**
   - 支持一键智能识别 `ip:port:user:pass`（住宅代理列表）、Clash/Mihomo YAML、Base64 订阅、Surge `.conf` 及 10 种代理协议（支持 12+ 种分享链接前缀：`vless` Reality、`vmess`、`trojan`、`ss`/`shadowsocks`、`hysteria2`/`hy2`、`tuic`、`anytls`、`socks5`/`socks5h`、`http`/`https`、`ssh`），支持 2–5 跳 `dialer-proxy` 链式代理。
   - 默认路由强制为 `MATCH,REJECT`（零 `DIRECT` 回退）；代理密码、UUID 与私钥全部经 `SecretVault` 加密存储（macOS 采用本地 `0600` AAD 绑定 `AES-256-GCM` 免钥匙串密码弹窗，Windows 采用系统静默 DPAPI，`fsync` + `.bak` 容灾），运行时配置落于按 UID 隔离的 `0700` 易失目录。

4. **仅限授权项目目录挂载 + Electron 45（Chromium 156）全上下文反检测独立窗口**
   - **`MountGuard` 严格边界校验**：严禁挂载 `/`、`$HOME`、`$HOME/Library` 及任何隐藏敏感目录（`~/.ssh`、`~/.claude`、`~/.aws` 等），在环境内通过 `bindfs` / 受限隧道统一映射为中立路径 `/workspace/projects/<alias>`（严格执行 `readOnly` 只读挂载）。
   - **全执行上下文反检测独立窗口**：每个环境独占 `persist:claudedeck-p-<id>` 分区，覆盖主文档、跨源/同源/`srcdoc` `iframe` 及 `Worker` / `SharedWorker` / `ServiceWorker`（含嵌套子 Worker），提供 UA-Reduction 规范冻结对齐、`WebCodecs` 硬件编解码能力掩码、坐标一致的确定性 Canvas 噪点（`toDataURL` / `toBlob` / `getImageData` / `OffscreenCanvas` / WebGL `readPixels` 像素级一致）、WebGPU 适配保护、原生 `Function.prototype.toString` 掩码与 `Screen.prototype` 指标对齐。

5. **存储与缓存卫生管理（控制台可视化清理 UI + `claude-vm prune` CLI）**
   - 内置 Storage & Cache Hygiene 面板与 `claude-vm prune` 命令，默认安全预览（Dry-Run）可回收空间，支持一键清理孤立运行时目录、残留 Mihomo/临时目录、VM/Lima 缓存及已停止环境的浏览器可再生缓存（`Cache` / `Code Cache` / `GPUCache` 等），全程严格跳过符号链接并保护 `Cookies`、`Local Storage`、`IndexedDB`、`state.json` 与 `secrets.enc.json` 不受影响。

## 工程结构

```text
claude-vm/
├── apps/
│   ├── desktop/          # Electron 45 (Chromium 156) + React 19 + Vite 控制台、零命令行首次运行向导、反检测独立窗口、分屏译文伴侣窗与 RFB 3.8 / XDND v5 VNC 视口
│   └── server/           # 远程 VPS 加密隧道宿主服务
├── packages/
│   ├── shared/           # Zod 契约、57 条 IPC 定义、MountGuard、EnvSanitizer、GeoLocale、ProxyLineParser、FleetAudit、BackupCrypto
│   ├── fingerprint/      # 真实硬件主板/SMBIOS 库、USB 音频库、全局去重 CSPRNG 指纹生成、克隆与一键换机
│   ├── proxy-core/       # 供应链锁定 Mihomo v1.19.10 安装器、配置编译、YAML/URI/Surge 解析、本机代理发现、代理绑定双向翻译桥接与出口 IP/TZ 核验
│   ├── tunnel/           # 自动重连 WSS + TLS DER SHA-256 证书锁定、受限项目文件桥接与鉴权 WsVncBridge
│   ├── runtime-driver/   # 纯 Node 供应链锁定 Lima v2.3.0 安装器、前置安全门禁、隔离 Bundle 生成、Lima/Linux NetNS/WSL2 跨平台驱动与 5h/7d 配额调度
│   └── cli/              # claude-vm CLI（list / audit / doctor / verify --all / prune / backup export|verify / inspect / dispatch）
├── guest/                # Debian 13 独立命名空间 + nftables 防火墙 + Keyring/Xvnc/XDND/IME 引导脚本与安装器
├── deploy/               # 远程 VPS Docker / Compose / 一键安全部署脚本
├── scripts/              # 真实 Electron 45 端到端沙箱与 57 通道冒烟测试 (smoke-electron.mjs)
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

# 一键打包 macOS (.dmg) 与 Windows (Setup .exe + Portable .zip) 发行包
pnpm run package:release

# CLI 常用运维指令
pnpm --filter @claudedeck/cli exec node ./dist/cli.js doctor
pnpm --filter @claudedeck/cli exec node ./dist/cli.js verify --all --concurrency 3
pnpm --filter @claudedeck/cli exec node ./dist/cli.js prune --dry-run
pnpm --filter @claudedeck/cli exec node ./dist/cli.js backup export --out ./fleet.cdeck --passphrase-env CLAUDEDECK_BACKUP_PASS
```

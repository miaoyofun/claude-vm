# ClaudeDeck

**ClaudeDeck** 是一款面向 **Claude Desktop / Claude Code / 独立反检测浏览器** 的指纹浏览器式多环境隔离工作台，融合了 [Claude-Cage](https://github.com/Lee-xeo/Claude-Cage) 的系统级设备指纹与防泄露代理设计，以及 [cc-desk-tunnel](https://github.com/sun168567/cc-desk-tunnel) 的单端口加密隧道与本机项目解耦执行架构。

## 核心安全与防关联红线（Hard Invariants）

1. **代理出口时区（`TZ`）与 `Locale`（`en_US.UTF-8`）强制自动对齐**
   - 每个 Profile 启动或打开独立反检测窗口前，必须通过专属代理监听端口实测公网出口，将出口 IP 对应的时区规范化为标准 IANA 时区（如 `America/Los_Angeles`、`Europe/London`），同步注入容器 `TZ` / `/etc/timezone` / `/etc/localtime` 与独立窗口 CDP `Emulation.setTimezoneOverride`。
   - 系统与浏览器区域默认锁定 `en_US.UTF-8` / `en-US`（可选按出口国家映射英语变体），**绝不继承宿主机时区（如 `Asia/Shanghai`）或宿主机语言（如 `zh_CN.UTF-8`）**。
   - 出口不可用、国家不匹配、缓存过期或无法解析合法 IANA 时区时，前置门禁直接阻断启动（Fail-Closed）；运行中的 Profile 与打开的独立窗口禁止热切换代理/区域配置。

2. **全协议 Mihomo 代理核心 + 本地客户端自动发现 + Fail-Closed 防泄露**
   - 支持导入 Clash/Mihomo YAML、Base64 订阅、Surge `.conf`（含 `underlying-proxy` 链路与受限本地 `#!include`）及 12 种分享链接（`vless` Reality、`vmess`、`trojan`、`ss`、`hysteria2`、`tuic`、`anytls`、`socks5`、`http`、`ssh`），支持 2–5 跳 `dialer-proxy` 代理链。
   - 支持只读自动发现本机代理客户端配置（Clash Verge Rev / Mihomo Party / Clash Nyanpasu / ClashX / Surge / FlClash，自动识别加密私有格式并拒绝越权解密）。
   - 每个 Profile 分配独立本地监听端口，默认路由强制为 `MATCH,REJECT`（零 `DIRECT` 回退）；代理密码、UUID、私钥与嵌套认证头全部经 `safeStorage` 递归剥离加密，不落明文 `state.json`；未安装 `mihomo` 二进制时，标准 HTTP/SOCKS5 节点自动通过纯 Node 本地混合桥接运行。

3. **仅限指定项目文件夹挂载/隧道 + 零宿主机家目录与环境变量继承**
   - `MountGuard` 在配置期与启动期执行 `realpath` 与逐层 `lstat` 校验（含悬空符号链接拦截）：**严禁挂载 `/`、宿主机 `$HOME`、其他用户家目录、系统目录、`$HOME/Library` 及任何隐藏点目录（`~/.ssh`、`~/.claude`、`~/.config`、`~/.aws` 等）**。
   - 项目目录在隔离环境与受限项目文件浏览器中统一映射为中立路径 `/workspace/projects/<alias>`，所有文件错误与输出严格脱敏宿主机真实路径；远程隧道默认禁止宿主机命令执行（`allowExec: false`），文件读写使用 `O_NOFOLLOW` 防符号链接 TOCTOU。
   - `EnvSanitizer` 对所有子进程、容器环境与隧道工具采用从零白名单构造环境变量，彻底切断 `process.env` 继承。

4. **Electron 原生反检测独立窗口 + Debian 13 容器/VM + 远程 VPS 一键部署**
   - **原生反检测独立窗口**：每个 Profile 独占 `persist:claudedeck-p-<id>` Session 分区、强制专属代理（`proxyBypassRules: '<-loopback>'` + `webRequest` 子资源拦截）、CDP `Emulation.setTimezoneOverride` / `setLocaleOverride` / `setDeviceMetricsOverride` / `Page.addScriptToEvaluateOnNewDocument`（覆盖主框架与 `iframe`）、`devTools: false` + CDP 断开即时销毁 Kill-Switch、内置离线指纹/时区/WebRTC 自检页、双窗口并排，且 Full Reset / 删除 Profile 时彻底清除持久化 Cookie 与存储。
   - **跨平台隔离运行层**：内置 macOS Apple Silicon Lima/Debian 13 单底座多容器编排（每 Profile 独立 `/30` 子网、独立 `netns`、`nftables` 默认丢弃与独立 `.Xauthority`/`Xvnc` 会话）、Linux 原生 `netns` 与 Windows WSL2 引导计划，配套本机鉴权 `WsVncBridge` 与控制台 VNC 视口。
   - **远程 VPS 部署套件**：提供 `deploy/Dockerfile`、`deploy/docker-compose.yml`（非 root UID `10001`、`/data:ro`、`cap_drop: [ALL]`、`read_only: true`）与 `deploy/install-vps.sh`（单命令生成 256-bit 令牌与 SAN 证书，日志自动脱敏 Token）。
   - **全队列防关联审计 & `.cdeck` 加密备份**：内置跨全部 Profile 的硬件指纹/端口/子网碰撞审计看板，以及基于 `scrypt` + `AES-256-GCM`（header 绑定 AAD）的 `.cdeck` 备份导入导出（自动剔除宿主机挂载路径、远程凭据与陈旧出口缓存）。

## 工程结构

```text
claudedeck/
├── apps/
│   ├── desktop/          # Electron + React 19 + Vite 指纹控制台、原生反检测窗口与多开工作台
│   └── server/           # 远程 VPS 加密隧道宿主服务
├── packages/
│   ├── shared/           # Zod 契约、36 条 IPC 定义、MountGuard、EnvSanitizer、GeoLocale
│   ├── fingerprint/      # 68 款真实 PC/主板库、12 款 USB 音频库、CSPRNG 指纹生成、克隆与换机
│   ├── proxy-core/       # Mihomo 编译、YAML/URI/Surge 解析、本机代理发现、出口 IP/TZ 核验与本地桥接
│   ├── tunnel/           # WSS + TLS DER SHA-256 锁定、受限项目桥接与本机鉴权 WsVncBridge
│   └── runtime-driver/   # 前置安全门禁、隔离 Artifact 生成、Lima/Linux NetNS/WSL2 跨平台驱动
├── guest/                # Debian 13 netns + nftables 防泄露脚本与 Guest 环境安装脚本
├── deploy/               # VPS Docker / Compose / 一键安全安装脚本
├── scripts/              # 真实 Electron 启动冒烟测试 (smoke-electron.mjs)
└── docs/
    └── architecture-spec.md
```

## 快速启动与验证

```bash
git clone https://github.com/miaoyofun/claude-vm.git
cd claude-vm

# 安装依赖
pnpm install

# 全量构建全部核心包与桌面端
pnpm run build

# 全量 TypeScript 类型检查
pnpm run typecheck

# 运行全量自动化单元测试与集成测试
pnpm test

# 运行真实 Electron 二进制冒烟测试（验证沙箱隔离、CSP、Preload 与 36 条 IPC）
pnpm run smoke

# 启动 Electron 桌面指纹控制台
pnpm run start

# （可选）在远程 Linux VPS 一键部署加密隧道服务
sudo bash deploy/install-vps.sh --public-host <YOUR_VPS_IP_OR_DOMAIN> --port 8787
```

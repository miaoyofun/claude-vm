# ClaudeDeck

**ClaudeDeck** 是一款面向 **Claude Desktop / Claude Code / 授权浏览器** 的反检测指纹浏览器式多环境隔离工作台，融合了 [Claude-Cage](https://github.com/Lee-xeo/Claude-Cage) 的系统级设备指纹与防泄露代理设计，以及 [cc-desk-tunnel](https://github.com/sun168567/cc-desk-tunnel) 的单端口加密隧道与本机项目解耦执行架构。

## 核心安全与防关联红线（Hard Invariants）

1. **代理出口时区（TZ）与 Locale（`en_US.UTF-8`）强制自动对齐**
   - 每个 Profile 启动前必须通过专属代理监听端口完成真实公网出口核验，提取公网 IP 对应的 **IANA 时区**（如 `America/Los_Angeles`、`Europe/London`、`Asia/Tokyo`），自动注入环境 `TZ`、`/etc/timezone` 与 `/etc/localtime`。
   - 系统与浏览器区域强制锁定为 `en_US.UTF-8` / `en-US`（可选按国家映射英语变体如 `en_GB.UTF-8`），**严禁继承宿主机时区（如 `Asia/Shanghai`）或宿主机语言环境（如 `zh_CN.UTF-8`）**。
   - 若出口不可用、国家不匹配或无法解析合法 IANA 时区，前置门禁直接阻断启动（Fail-closed）。

2. **全协议 Mihomo 代理核心 + Fail-Closed 零直连泄露**
   - 支持导入 Clash/Mihomo YAML、Base64 订阅及分享链接（`vless://` 含 Reality、`vmess://`、`trojan://`、`ss://`、`hysteria2://`、`tuic://`、`anytls://`、`socks5://`、`http://`、`ssh://`），并支持基于 `dialer-proxy` 的多跳链式代理（中转 -> 落地）。
   - 每个 Profile 分配独立的本地监听端口；默认路由规则强制为 `MATCH,REJECT`（绝不生成 `DIRECT` 回退）；客机 Linux `netns` + `nftables` 默认丢弃一切非代理网关流量及全部 IPv6 / WebRTC 非代理 UDP 流量。

3. **仅限指定项目文件夹挂载/隧道 + 零宿主机家目录与环境变量继承**
   - `MountGuard` 在配置与启动双阶段执行 `realpath` 规范化校验：**严禁挂载 `/`、宿主机 `$HOME`、`$HOME` 父目录、系统目录、`$HOME/Library` 以及任何隐藏点目录（如 `~/.ssh`、`~/.claude`、`~/.config`、`~/.aws`）**，并在每次隧道文件读写/命令执行时拦截 `..` 与符号链接越界逃逸。
   - 项目目录在隔离环境内统一映射为中立路径 `/workspace/projects/<alias>`，不暴露宿主机用户名与真实路径。
   - `EnvSanitizer` 对所有子进程、容器环境与隧道命令执行采用**从零白名单构造环境变量**，彻底切断宿主 `process.env`（`ANTHROPIC_*`、`CLAUDE_*`、`SSH_AUTH_SOCK`、`HOME`、`USER`、`LANG`、`TZ` 等零泄露）。

## 工程结构

```text
claudedeck/
├── apps/
│   ├── desktop/          # Electron + React 19 + Vite 指纹控制台与多开工作台
│   └── server/           # 远程 VPS 加密隧道与隔离容器宿主服务
├── packages/
│   ├── shared/           # Zod 契约、IPC 定义、MountGuard、EnvSanitizer、GeoLocale
│   ├── fingerprint/      # 离线真实硬件/音频/显示型号库、加密随机指纹生成、克隆与一键换机
│   ├── proxy-core/       # Mihomo 配置编译、全协议解析、链式代理、出口 IP/TZ 核验与本地桥接
│   ├── tunnel/           # WSS + SHA-256 证书指纹锁定 + 受限项目目录远程桥接
│   └── runtime-driver/   # 统一运行时状态机、前置安全门禁、macOS Lima/容器驱动与远程隧道驱动
├── guest/                # Debian 13 netns + nftables 防泄露与桌面工作台初始化脚本
└── docs/
    └── architecture-spec.md
```

## 快速启动与验证

```bash
# 安装依赖
pnpm install

# 构建全部核心包与桌面端
pnpm run build

# 运行全量自动化安全与单元/集成测试
pnpm test

# 启动 Electron 桌面控制台
pnpm run start
```

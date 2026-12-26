<p align="center">
  <img src="./apps/desktop/public/logo.svg" width="84" height="84" alt="Claude-VM" />
</p>

<h1 align="center">Claude-VM</h1>

<p align="center">
  面向 <b>Claude Desktop</b>、<b>Claude Code</b> 与网页端的多账号隔离工作台。<br />
  支持 macOS（Lima Linux VM）、Windows 与 Linux。
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.1-red.svg" alt="License: MITNC-1.1" /></a>
</p>

<p align="center">
  <a href="https://github.com/miaoyofun/claude-vm/releases/latest">下载安装包</a> ·
  <a href="#核心能力">核心能力</a> ·
  <a href="#源码构建">源码构建</a> ·
  <a href="./docs/architecture-spec.md">架构文档</a> ·
  <a href="./LICENSE">许可证</a>
</p>

---

## 下载安装（`v0.2.3`）

| 平台 | 安装包 |
| --- | --- |
| **macOS（Apple Silicon）** | [Claude-VM-0.2.3-macOS-arm64.dmg](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.3/Claude-VM-0.2.3-macOS-arm64.dmg) |
| **macOS（Intel）** | [Claude-VM-0.2.3-macOS-x64.dmg](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.3/Claude-VM-0.2.3-macOS-x64.dmg) |
| **Windows（x64）** | [安装版 Setup.exe](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.3/Claude-VM-0.2.3-Windows-x64-Setup.exe) · [便携版 Portable.zip](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.3/Claude-VM-0.2.3-Windows-x64-Portable.zip) |
| **Linux（x64）** | [Debian/Ubuntu .deb](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.3/Claude-VM-0.2.3-Linux-x64.deb) · [便携版 .tar.gz](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.3/Claude-VM-0.2.3-Linux-x64.tar.gz) |

校验文件：[SHA256SUMS.txt](https://github.com/miaoyofun/claude-vm/releases/download/v0.2.3/SHA256SUMS.txt)（应用内置自动校验更新）。

> **首次打开**：macOS 如提示未公证，执行 `xattr -cr /Applications/Claude-VM.app` 或在「隐私与安全性」点击「仍要打开」；Windows SmartScreen 点击「更多信息 → 仍要运行」。

## 核心能力

- **一体化隔离工作台**：每个环境内置独立浏览器、`Claude Desktop` 与 `Claude Code` 终端；桌面端登录与外链自动跳转至该环境浏览器并完成 OAuth 回传，与宿主机完全隔离。
- **独立网络与出口防泄漏**：每环境独立 Linux 命名空间与专属代理端口，强制 `MATCH,REJECT`（无直连回退）、加密 DoH DNS 与自动对齐出口时区/语言；支持出口可达性检测、域名分流（如支付专用出口）与漂移熔断。
- **硬件级反检测**：独立硬件指纹与浏览器分区，覆盖主页面、`iframe` 与 `Worker`，支持 WebGL / WebGPU / Canvas / 字体一致性对齐与一键净室重置。
- **多代理与多账号管理**：一键导入本机 Clash / Surge 配置、订阅链接与常见代理协议（支持链式代理与无损订阅刷新）；内置账号池配额记录与会话接力。
- **开箱即用**：首次启动自动引导安装运行底座与代理内核，无需手动配置；支持双向中英翻译、VNC 截图粘贴/文件传输、快照回滚与远程 VPS 一键部署。

## 源码构建

```bash
git clone https://github.com/miaoyofun/claude-vm.git
cd claude-vm
pnpm install
pnpm run build
pnpm run start
```

<details>
<summary>开发检查、打包与目录结构</summary>

```bash
pnpm run typecheck        # 类型检查
pnpm run lint             # ESLint 检查
pnpm test                 # 单元测试与集成测试
pnpm run smoke            # Electron 沙箱与反检测冒烟测试
pnpm run package:release  # 构建发行安装包
```

```text
claude-vm/
├── apps/
│   ├── desktop/          # Electron 桌面工作台（浏览器 / VNC / 终端）
│   └── server/           # 远程 VPS 加密隧道服务端
├── packages/
│   ├── shared/           # 共享契约、IPC 定义、挂载守卫与加密备份
│   ├── fingerprint/      # 硬件与浏览器反检测指纹引擎
│   ├── proxy-core/       # Mihomo 代理编排、出口核验与分流路由
│   ├── tunnel/           # WSS + TLS 证书锁定隧道与 VNC 桥接
│   ├── runtime-driver/   # Lima VM / 容器隔离运行时与文件快照管理
│   └── cli/              # claude-vm 命令行工具
├── guest/                # Linux 隔离命名空间与桌面初始化脚本
├── deploy/               # 远程 VPS 部署脚本
└── docs/                 # 架构与安全设计文档
```

</details>

## 许可证

本项目采用 [MIT + No Capture License (`MITNC-1.1`)](./LICENSE) 授权。

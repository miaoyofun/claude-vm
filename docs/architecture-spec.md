# Claude-VM Architecture & Security Specification

## 1. Overview & Goals

**Claude-VM** is an anti-detect / fingerprint-browser-style desktop workbench & CLI that isolates multiple **Claude Desktop**, **Claude Code**, and **Chromium Browser** environments ("Profiles"), combining:
- **`Lee-xeo/Claude-Cage`** strengths: per-profile machine identity & device fingerprint isolation, embedded Mihomo full-protocol proxy core, strict fail-closed network guard (zero direct fallback, zero DNS leak), and side-by-side multi-account Claude Desktop + Browser + Code isolation.
- **`sun168567/cc-desk-tunnel`** strengths: TypeScript + Electron + React control plane, single-port encrypted WSS + pinned TLS certificate fingerprint + HTTP/2 CONNECT + jailed project execution tunnel separating where Claude runs from where the user's source code lives.

## 2. Hard Security & Anti-Correlation Invariants (Non-Negotiable)

1. **Mandatory Proxy Exit TZ & Locale Auto-Alignment (`GeoLocaleGuard`)**
   - Every Profile resolves its actual public exit IP and IANA timezone (`TZ`, e.g., `America/Los_Angeles`, `Europe/London`, `Asia/Tokyo`) through its dedicated proxy listener **before** any runtime process or container boots.
   - `TZ`, `/etc/timezone`, and `/etc/localtime` are automatically locked to the verified exit node's IANA timezone.
   - `LANG` / `LC_ALL` / browser `Accept-Language` are strictly locked to `en_US.UTF-8` (`en-US`) by default (with optional country-matched English locale such as `en_GB.UTF-8` or explicit user opt-in `zh_CN.UTF-8` via `localeMode: 'zh_CN'`), **never** implicitly inheriting host timezone (`Asia/Shanghai`) or host locale (`zh_CN.UTF-8`).
   - If proxy verification fails or returns an invalid/missing IANA timezone, Profile launch is **aborted** (fail-closed).

2. **Fail-Closed Network Isolation (`FailClosedProxyGuard`)**
   - Each Profile receives an isolated local Mihomo listener (`mixed-port` + DNS) bound exclusively to its assigned proxy node or `dialer-proxy` chain.
   - Default Mihomo routing rule is `MATCH,REJECT` — **never** `DIRECT`.
   - Guest `netns` / `nftables` rules drop all non-loopback traffic except the dedicated host-bridge proxy gateway, blocking UDP/QUIC/WebRTC STUN leaks, raw IPv6 leaks, and local LAN probing.

3. **Strict Project-Only Mount & Tunnel Whitelist (`MountGuard`)**
   - Only explicitly user-authorized project folders are exposed to a Profile (via read/write or read-only bind mounts locally, or jailed SFTP/command execution over the WSS/HTTP2 tunnel remotely).
   - Host paths are canonicalized via `fs.realpathSync` on every registration and runtime operation.
   - **Hard Deny List**: `/`, `$HOME`, parent directories of `$HOME` (`/Users`, `/home`), OS system paths (`/System`, `/Library`, `/etc`, `/var`, `/private`, `C:\Windows`), `$HOME/Library`, `$HOME/AppData`, and **any dot-directory or dotfile under `$HOME`** (`~/.ssh`, `~/.claude`, `~/.aws`, `~/.config`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.npmrc`, etc.), plus any symlink escaping the authorized project root.
   - Guest sees only sanitized neutral paths: `/workspace/projects/<guestAlias>` — host username and absolute path are never exposed.

4. **Zero Host Environment Inheritance (`EnvSanitizer`)**
   - No child process (Mihomo sidecar, VM/container launcher, tunnel worker, or jailed project command) ever receives `process.env`.
   - Every environment map is built from an explicit scratch allowlist (`PATH`, neutral `HOME`, neutral `USER`/`LOGNAME`, aligned `TZ`, aligned `LANG=en_US.UTF-8` / `LC_ALL=en_US.UTF-8`, `TERM`, and profile-scoped proxy variables).
   - Host `ANTHROPIC_*`, `CLAUDE_*`, `SSH_AUTH_SOCK`, `AWS_*`, `GITHUB_*`, `HOME`, `USER`, `TZ`, `LANG`, `LC_*`, and OS session tokens are unconditionally stripped.

## 3. Monorepo Architecture

- `packages/shared` (`@claudedeck/shared`): Zod schemas, 44 IPC contracts, `MountGuard`, `EnvSanitizer`, `GeoLocaleResolver`, `ProxyLineParser`, `FleetAudit`, and `BackupCrypto`.
- `packages/fingerprint` (`@claudedeck/fingerprint`): Offline `crypto.randomInt` / `crypto.randomBytes` rejection-sampled device identity engine (real PC/motherboard hostname catalog, locally-administered unicast MAC, `/etc/machine-id`, UUID v4, SMBIOS serials, real USB audio device catalog, display/viewport generator, isolated guest Linux users, Quick Reset vs Full Reset, Profile Cloning).
- `packages/proxy-core` (`@claudedeck/proxy-core`): Universal Clash/Mihomo YAML + share URI parser (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`/`hy2://`, `tuic://`, `anytls://`, `socks5://`, `http://`, `ssh://`), `dialer-proxy` chain compiler, per-profile Mihomo config generator (`MATCH,REJECT`), sidecar manager, and live HTTPS Egress + Geo/Timezone verifier.
- `packages/tunnel` (`@claudedeck/tunnel`): Encrypted WSS + SHA-256 certificate fingerprint pinning + multiplexed RPC, jailed project filesystem/exec bridge (enforcing `MountGuard` and `EnvSanitizer` on every operation), and authenticated `WsVncBridge`.
- `packages/runtime-driver` (`@claudedeck/runtime-driver`): Unified `ProfileRuntimeDriver` state machine with mandatory pre-flight egress + TZ/Locale gate, implementing `MacOSLimaContainerDriver` (single Debian 13 base VM + per-profile `netns`/`nftables` container), `LinuxNetnsDriver`, `Wsl2GuestDriver`, `RemoteVpsTunnelDriver`, `LocalPreviewDriver`, and multi-account `AccountScheduler`.
- `packages/cli` (`@claudedeck/cli`): Headless operator CLI (`list`, `audit`, `doctor`, `verify`, `backup export|verify`, `inspect`, `dispatch`).
- `guest/`: Debian 13 Guest Agent & `netns`/`nftables`/Xvnc/Keyring/IME/Claude Desktop/Chromium/Claude Code bootstrap scripts.
- `apps/server` (`@claudedeck/server`) & `deploy/`: Remote Linux VPS tunnel & container host daemon plus Docker/Compose/installer deployment kit.
- `apps/desktop` (`@claudedeck/desktop`): Cross-platform Electron 45 + React 19 + Vite anti-detect console, standalone `Claude-VM.app` launcher, isolated anti-detect browser windows, and RFC 6143 VNC + Extended Clipboard workbench (`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `safeStorage` secret encryption).

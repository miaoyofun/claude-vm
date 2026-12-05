# CLAUDE.md — Claude-VM Engineering Constitution

## Project Purpose
**Claude-VM** is an anti-detect / fingerprint-browser-style desktop application & CLI workbench isolating multiple **Claude Desktop**, **Claude Code**, and **Chromium Browser** environments across local containers/VMs, native Electron anti-detect windows, and remote Linux VPS encrypted tunnels.

## Hard Security & Anti-Correlation Invariants (NEVER VIOLATE)
1. **Mandatory Proxy Exit `TZ` & `Locale` (`en_US.UTF-8` default; `zh_CN.UTF-8` explicit opt-in) Auto-Alignment**
   - Every profile launch and isolated window MUST verify live egress through its dedicated local proxy listener and canonicalize the resolved IANA timezone (`packages/shared/src/geo-locale.ts`).
   - `TZ` is locked to the exit IP's IANA timezone; default `LANG`/`LC_ALL` is `en_US.UTF-8` (`en-US`) with zero host `process.env` inheritance, and `zh_CN.UTF-8` (`zh-CN`) is permitted ONLY via explicit user opt-in (`localeMode: 'zh_CN'`) — **never** inherited from host timezone (`Asia/Shanghai`) or host locale (`zh_CN`).
   - Running profiles and open isolated windows MUST block hot-swapping proxy/locale/runtime config.
2. **Strict Project-Only Mount & Tunnel Whitelist (Zero Host `$HOME` Leak)**
   - `packages/shared/src/mount-guard.ts` canonicalizes paths via `realpath` + downward `lstat` walk (blocking `/`, `$HOME`, sibling user homes, OS dirs, `$HOME/Library`, any `$HOME/.*` dot-directory, and dangling symlinks).
   - Guest & remote tunnel see ONLY `/workspace/projects/<guestAlias>`. Error messages and command outputs MUST redact `hostPath` and `os.homedir()`.
   - Remote `JailedProjectBridge` disables host command execution by default (`allowExec: false`) and uses `O_NOFOLLOW` descriptor-bound reads/writes.
3. **Zero Host `process.env` Inheritance**
   - Every `spawn` / `execFile` call MUST build its env from scratch via `buildIsolatedHostToolEnv` or `buildIsolatedGuestEnv` (`packages/shared/src/env-sanitizer.ts`), never inheriting `process.env`.
4. **Fail-Closed Proxy, Resilient Pinned WSS Tunnel, Backup Crypto & Deep Anti-Detect Electron 45 Windows**
   - Mihomo configs MUST use `rules: ['MATCH,REJECT']` (zero `DIRECT` fallback).
   - Remote WSS tunnels verify raw DER X.509 SHA-256 fingerprint via `crypto.timingSafeEqual` **before** HTTP `Upgrade` or Bearer auth, including across automatic exponential-backoff reconnects.
   - Isolated anti-detect windows run on Electron 45 (Chromium 156) with `isolated-window-preload.ts` (zero `window.claudedeck` IPC), `proxyBypassRules: '<-loopback>'`, `webRequest` public-HTTPS filter, `devTools: false`, CDP detach kill-switch, deep anti-detect overrides (Client Hints `userAgentMetadata`, `Target.setAutoAttach` for Web Workers & OOPIFs, Audio/WebGL/Canvas fingerprint defenses), and full `persist:claudedeck-p-<id>` storage/cookie wipe on Full Reset and Delete.
   - Proxy passwords, UUIDs, SSH PEM keys, and nested `plugin-opts`/`headers` secrets are encrypted in `SecretVault` and stripped from `state.json` and renderer IPC. Encrypted `.cdeck` backups (`packages/shared/src/backup-crypto.ts`) use v3 `scrypt` (`N=131072`) + `AES-256-GCM` with canonical header AAD (legacy v1/v2 `N=16384` decrypt support), strip stale `geo`/mounts/remote VPS secrets, and NEVER accept raw `--passphrase` CLI arguments.

## Monorepo Map
- `packages/shared`: Zod schemas, 44 IPC contracts, `geo-locale.ts`, `mount-guard.ts`, `env-sanitizer.ts`, `network-guard.ts`, `proxy-line-parser.ts`, `fleet-audit.ts`, `backup-crypto.ts`.
- `packages/fingerprint`: CSPRNG rejection-sampled device identity engine (68 PC/motherboard models, 12 USB audio interfaces).
- `packages/proxy-core`: Clash/Mihomo YAML, 12 share URI schemes, Surge `.conf`, local client read-only discovery, Mihomo config compiler, local bridge, and SHA-256 binary installer.
- `packages/tunnel`: Resilient auto-reconnecting pre-upgrade SHA-256 pinned WSS tunnel, `JailedProjectBridge`, and `WsVncBridge`.
- `packages/runtime-driver`: Preflight gate, bundle generator (`nftables.conf`, `lima-base.yaml`, `guest-env.json`), `ProfileRuntimeManager`, cross-platform drivers, and multi-account `AccountScheduler`.
- `packages/cli`: `claudedeck` CLI (`list`, `audit`, `doctor`, `verify [<profile> | --all]`, `backup export|verify`, `inspect`, `dispatch`).
- `apps/server` + `deploy/`: Hardened non-root remote VPS tunnel server & Docker/Compose/installer kit.
- `apps/desktop`: Electron 45 (Chromium 156) main (`DeckService`, `IsolatedWindowManager`, `SecretVault`, `.cdeck` backup), sandboxed preloads, and React 19 + Vite console UI (including RFC 6143 `VncAuth` + `DesktopSize` + Clipboard `RfbClient` / `VncCanvasViewer`).
- `guest/`: Debian 13 `netns`/`nftables` isolation scripts and guest provisioning installer.

## Verification Commands (Verify-First Gate)
```bash
pnpm run build      # Compile all packages, server, CLI, Electron main/preloads, Vite renderer
pnpm run typecheck  # Strict tsc --noEmit across every workspace
pnpm run lint       # ESLint 9 strict check (zero warnings, zero explicit `any`)
pnpm test           # Full Vitest suite across packages, server, CLI, and desktop
pnpm run smoke      # Live Electron macOS binary smoke test (incl. real isolated CDP TZ/Locale proof)
```

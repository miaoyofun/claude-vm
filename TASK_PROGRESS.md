# Claude-VM Autonomous Task Progress Ledger

> Updated continuously per the Autonomous Loop Protocol. Read `CLAUDE.md` + this file immediately to recover context after compaction.

## Completed Baseline (v0.1 – v0.2, commits `3852fd4`..`dba9a91`)
- [x] Monorepo scaffold & `@claudedeck/shared` security primitives (`GeoLocale`, `MountGuard`, `EnvSanitizer`)
- [x] `@claudedeck/fingerprint` CSPRNG real hardware/audio/display catalog & Chromium flags
- [x] `@claudedeck/proxy-core` Clash YAML / 12-URI / Surge parser, local discovery, Mihomo compiler (`MATCH,REJECT`), local HTTP/SOCKS5 bridge & Egress/TZ verifier
- [x] `@claudedeck/tunnel` SHA-256 TLS-pinned WSS tunnel, `JailedProjectBridge` (`O_NOFOLLOW`, `allowExec: false`), `WsVncBridge`
- [x] `@claudedeck/runtime-driver`, `guest/` Debian 13 isolation scripts, `apps/server`, and hardened `deploy/` VPS kit
- [x] `@claudedeck/desktop` Electron console, native anti-detect `IsolatedWindowManager` (CDP TZ/Locale/Screen + `<-loopback>` + detach kill-switch + partition wipe), Fleet Audit, `.cdeck` v2 backup, React 19 UI, and live Electron smoke test (122/122 tests passing)

---

## Autonomous Loop Milestones (v1.0 Push)

### Milestone M1: Governance, Strict ESLint 9 (`pnpm lint`), & Shared `network-guard.ts` Deduplication
- [x] Create root `CLAUDE.md` and `TASK_PROGRESS.md`
- [x] Install ESLint 9 + `typescript-eslint` + `eslint-plugin-react-hooks` and configure zero-warning `pnpm lint` (banning `any`)
- [x] Create canonical `@claudedeck/shared` `network-guard.ts` (`isPrivateOrLocalHostname`, `isForbiddenPrivateIp`, `isSelfReferentialProxyLoopback`, `computeProfileSubnetSlot`) with unit tests (pure TS, zero `node:net` Vite warnings)
- [x] Deduplicate SSRF / loopback / subnet helpers across `packages/proxy-core`, `packages/runtime-driver`, and `apps/desktop` + remove lone `as any` in `mock-bridge.ts`
- [x] Verify `pnpm run build && pnpm run typecheck && pnpm run lint && pnpm test`, self-review Hard Invariants, and commit M1

### Milestone M2: Real RFB 3.8 VNC Decoder, Live `WsVncBridge` Wiring, & Multi-Account Quota Scheduler
- [x] Wire `WsVncBridge` lifecycle (start/stop + `vncWsUrl` + `vncAuthToken`) cleanly into `ProfileRuntimeManager` (`packages/runtime-driver`)
- [x] Implement real RFC 6143 RFB 3.8 binary decoder (handshake, `ServerInit`, `SetPixelFormat`, Raw/CopyRect `FramebufferUpdate` pixel renderer, mouse/keyboard forwarding, 16 MP OOM cap, bounds validation, FIFO Blob queue) in `VncCanvasViewer.tsx` + end-to-end binary test over `WsVncBridge`
- [x] Build `AccountScheduler` (`packages/runtime-driver/src/account-scheduler.ts`) with `5h`/`7d` quota tracking, `balanced` & `priority-order` dispatch respecting Hard Invariants (unconditional `en_XX.UTF-8` locale lock, proxy/TZ/country/auth/quota gates)
- [x] Add Account Pool & Quota Scheduler UI (`AccountPoolView.tsx`) in `apps/desktop` (29/29 renderer tests green)
- [x] Wire M2/M3 IPC in `DeckService` + Preload + `index.ts` (39 trusted IPC channels)

### Milestone M3: Real Mihomo SHA-256 Binary Installer & `@claudedeck/cli` (`claudedeck` CLI)
- [x] Implement `installMihomoBinary()` in `packages/proxy-core/src/mihomo-installer.ts` (strict `/MetaCubeX/mihomo/releases/` HTTPS allowlist, redirect-only CDN hosts, mandatory SHA-256 on custom URL, native executable magic verification, async gzip bomb cap, `0o755` atomic write, zero `process.env`)
- [x] Create `packages/cli` (`@claudedeck/cli`) providing `claudedeck list`, `claudedeck audit`, `claudedeck verify`, `claudedeck inspect`, and `claudedeck dispatch` (aligned default data dir with Electron, `$HOME` output redaction, delegated to `selectNextClaudeAccount`)

### Milestone M4: Refactor `deck-service.ts`, Live Chromium Isolated Window CDP Proof, & Final Security/Code Audit
- [x] Decompose `apps/desktop/src/main/deck-service.ts` into modular `proxy-secrets.ts` (fail-closed deep nesting + array stripping), `subscription-fetcher.ts` (DNS-pinned SSRF + malformed redirect guard), and `deck-service.ts`
- [x] Upgrade `scripts/smoke-electron.mjs` to launch a REAL isolated anti-detect `BrowserWindow` against a local mock proxy + GeoIP server (`America/Los_Angeles`) and verify inside live Chromium 35: `Intl` timezone === `'America/Los_Angeles'`, `navigator.language === 'en-US'`, `window.claudedeck === undefined`, `screen.width/height` exact match, all 6 self-test probes `PASS`, and `clearProfilePartition` on Full Reset (plus Electron 35 `about:blank` pre-CDP commit fix & `!app.isPackaged` production smoke gate)
- [x] Run parallel `security-auditor` + `code-reviewer` on the entire M1–M4 diff and remediate ALL Critical, High, and Important findings across 3 parallel hardening streams
- [x] Run final full gate (`pnpm run build && pnpm run typecheck && pnpm run lint && pnpm test && pnpm run smoke`), update `TASK_PROGRESS.md`, and commit M2–M4

### Milestone M5: 4-Subagent Full-Repo Audit Remediation & High-Priority Security Test Hardening
- [x] Run 4 parallel read-only audit subagents (`Full-Repo Security Auditor`, `Backend and Runtime Reviewer`, `Desktop and UI Code Reviewer`, `Test Coverage and Quality Auditor`) against commit `a086d31`
- [x] Stream A (`packages/shared`, `packages/proxy-core`): Fix `MountGuard` case-insensitive/Windows bypass, `network-guard` IPv6/loopback gaps, `env-sanitizer` `$HOME` prefix leak, `verifier` EOF hang + SSRF probe guard, `parser`/`surge-parser`/`compiler` `ca`/`private-key` file-path injection + multi-profile DNS listeners, `sidecar` CRLF/socks5-tls/no-plaintext-yaml, `mihomo-installer` mandatory SHA-256 (56/56 tests pass, 0 ESLint warnings)
- [x] Stream B (`packages/tunnel`, `packages/runtime-driver`, `packages/cli`, `apps/server`, `guest`, `deploy`): Fix fragmented WS `Buffer[]` corruption, `TunnelServer` shutdown/RPC disconnect/session eviction, `JailedProjectBridge` post-start mount-root pin, `profile-netns-init.sh` root symlink EoP + Xvnc VncAuth + `unshare --kill-child=SIGKILL` + `/etc/localtime`, WSL2 PowerShell CRLF `base64`, `bundle-generator` fingerprint alignment, `ProfileRuntimeManager` races, `apps/server` IPv6/cert/shutdown, `deploy/Dockerfile` `packages/cli` + `install-vps.sh` UID 10001, `claudedeck inspect` read-only default & `$HOME` redaction (54/54 tests pass, `bash -n` pass, 0 ESLint warnings)
- [x] Stream C (`apps/desktop/src/main`, `preload`, `vite.config.ts`, `index.html`, `smoke-electron.mjs`): Strip Electron/app tokens from isolated window UA, hook Web Workers via `Target.setAutoAttach`, fix `setDeviceMetricsOverride` (`width:0, height:0`), `closeAll` in-flight race, `SecretVault` `hasOwnProperty` + fail-closed corrupted `.vault.key` + AAD, `DeckService` validation-before-vault & stale egress & active-session guards, `profile-backup` scrypt v3 (`N=131072`), dev-only CSP plugin, plus 5 new security test suites & live Worker/UA smoke proof (55/55 main tests + live Chromium 35 Worker/UA smoke PASS)
- [x] Stream D (`apps/desktop/src/renderer`): Fix `VncCanvasViewer` `Fit`-mode pointer offset, `e.code` stuck-key & blur flush, non-passive `wheel`, fail-closed `autoTokenMatchesTarget`, `rfb-client` `Object.hasOwn` + Unicode `>0xff`, `ActiveWorkbenchView` cross-profile reset & ARIA, async sequence guards, `mock-bridge` parity, fix `App.test.tsx` race test, and add `VncCanvasViewer.test.tsx` (39/39 renderer tests pass, 0 ESLint warnings)
- [x] Run full Verify-First Gate (`pnpm run build && pnpm run typecheck && pnpm run lint && pnpm test && pnpm run smoke` + `bash -n`) — 23/23 test files (219/219 tests), 0 ESLint warnings, live Chromium 35 Worker/UA/7-probe smoke PASS — and commit Milestone M5 (`71fcba4`)

### Milestone M6: Electron 45 LTS Upgrade, Deep Anti-Detect (Client Hints / Hardware / Seeded Canvas), RFB VncAuth + Clipboard + DesktopSize, Shared FleetAudit & `claudedeck doctor`
- [x] Upgrade `apps/desktop` from EOL Electron 35 (`35.7.5`) to supported Electron 45 (`45.6.1`, Chromium `156.0.8078.129`) and verify live macOS arm64 smoke test PASS
- [x] Stream 1 (`packages/shared`, `packages/cli`): Extract canonical `runFleetIsolationAudit` into `packages/shared/src/fleet-audit.ts`, deduplicate CLI audit, and add read-only `claudedeck doctor` diagnostic command + tests (34/34 tests pass, 0 ESLint warnings)
- [x] Stream 2 (`apps/desktop/src/main`, `preload`, `smoke-electron.mjs`): Add Chrome Client Hints (`userAgentMetadata`) & per-profile `Emulation.setHardwareConcurrencyOverride` across Page + Workers, `navigator.webdriver=false`, `deviceMemory`, deterministic per-profile canvas noise seed, dynamic `connect-src` CSP scoping, and live Electron 45 smoke verification (61/61 main tests + live Electron 45 8-probe smoke PASS)
- [x] Stream 3 (`apps/desktop/src/renderer`): Implement pure-TS RFC 6143 §7.2.2 `VncAuth` (DES bit-reversed key), `DesktopSize (-223)` dynamic resize, `ClientCutText` clipboard sync UI + VncAuth password input in `VncCanvasViewer`, `⌘K`/`Ctrl+K` quick filter & redacted diagnostic export + known-vector DES tests (47/47 renderer tests pass, 0 ESLint warnings)
- [x] Stream 4 (`packages/runtime-driver`, `packages/tunnel`, `packages/proxy-core`, `guest`, `apps/server`): Wire gateway-locked `nftables` VNC reachability for hardened `VncAuth` `Xvnc`, native Linux `listenAddress` alignment, `WsVncBridge` VncAuth/DesktopSize/CutText live test, sidecar idempotency test, and `/healthz` operational telemetry (88/88 tests pass, `bash -n` pass, 0 ESLint warnings)
- [x] Deduplicate `apps/desktop/src/main/fleet-audit.ts` onto `@claudedeck/shared`, run M6 dual-agent diff self-review + remediate all 12 findings (live `onBeforeRequest` fail-closed CSP, OOPIF full CDP propagation, `TunnelClient.close()` & `Socks5UpstreamAgent` cleanup, `overrideGatewayIp` fallback fix, `doctor` fail-closed `.vault.key`, `lastError` redaction), pass full Verify-First Gate (24/24 test files, 251/251 tests, 0 ESLint warnings, Electron 45 live 8-probe smoke + `cspNoWildcardWss` PASS), and commit Milestone M6 (`9548c34`)

### Milestone M7: Resilient Tunnel Auto-Reconnect & Heartbeat, Subscription Refresh + Batch Egress + Proxy Filtering, Deep Audio/WebGL/Battery Anti-Detect, & Headless CLI `verify --all` / `.cdeck` Backup
- [x] Define shared M7 IPC contracts (`PROXIES_REFRESH_SOURCE`, `PROXIES_VERIFY_ALL_EGRESS`) and bundler stubs for shared `backup-crypto.ts`
- [x] Stream 1 (`packages/tunnel`, `packages/runtime-driver`, `apps/server`): Add `TunnelClient` ping/pong heartbeat & bounded exponential-backoff auto-reconnect with mandatory pre-Upgrade SHA-256 TLS re-pinning, `TunnelServer` session latency metrics, and `ProfileRuntimeManager` remote-VPS wiring + tests (53/53 tests pass, 0 ESLint warnings)
- [x] Stream 2 (`packages/shared/src/backup-crypto.ts`, `packages/cli`, `README.md`, `CLAUDE.md`): Extract canonical `.cdeck` v1/v2/v3 AES-256-GCM + OWASP `scrypt (N=131072)` crypto into `@claudedeck/shared`, add `claudedeck verify --all` & `claudedeck backup export/verify` (zero-arg passphrase file/env), refresh docs + tests (43/43 tests pass, 0 ESLint warnings)
- [x] Stream 3 (`apps/desktop/src/main`, `preload`, `smoke-electron.mjs`): Add deterministic per-profile WebGL vendor/renderer & AudioContext micro-perturbation + synthetic desktop battery + `Date.getTimezoneOffset()` live smoke proof, wire `refreshProxySource` & `verifyAllProfilesEgress` (41 frame-locked IPC channels), and deduplicate `profile-backup.ts` crypto onto `@claudedeck/shared` (66/66 main tests + live Electron 45 11-probe smoke PASS)
- [x] Stream 4 (`apps/desktop/src/renderer`): Add Subscription Refresh button + instant search / protocol pills / latency sort in `ProxyPoolView`, one-click Batch Egress Verification in `ProfilesView` & `SecurityGuardrailsView`, align `mock-bridge.ts` + tests (51/51 renderer tests pass, 0 ESLint warnings)
- [x] Run full Verify-First Gate + dual-agent M7 diff self-review (0 Critical / 0 High; remediated all 4 polish items: per-source `refreshProxySource` lock + live chain pruning, IPC `egress.error` & `homeDir` redaction + null-TZ fail-closed, hyphen-prefixed `--passphrase` abort, and `ProfilesView` batch-verify busy gating) — 24/24 test files, 272/272 tests, 0 ESLint warnings, Electron 45 live 11-probe smoke PASS — and commit Milestone M7 (`42a6149`)

### Milestone M8: Apple / macOS Sequoia Minimalist UI Redesign
- [x] Upgrade macOS window chrome (`titleBarStyle: 'hiddenInset'`, adaptive Light/Dark `#f5f5f7` / `#1c1c1e` background synced to `nativeTheme`) and add `<meta name="color-scheme" content="light dark" />`
- [x] Rebuild `styles.css` with authentic Apple Light & Graphite Dark `light-dark(...)` semantic tokens, SF Pro typography, Apple System Blue accent (`#0071e3` / `#0a84ff`), hairline borders, segmented controls, borderless squircle brand mark, serene empty states, and frosted `<dialog>` sheets
- [x] Declutter all 5 React views (`ProfilesView`, `ProxyPoolView`, `AccountPoolView`, `ActiveWorkbenchView`, `SecurityGuardrailsView`) + `App.tsx`: fix `+ +` duplicate symbol, replace noisy bilingual parentheticals with `.sr-only` aliases, add 3-state Apple appearance switcher (`浅色 / 自动 / 深色`), and verify 24/24 test files (273/273 tests), 0 ESLint warnings, and live Electron 45 smoke PASS (`2fbfc83`)

### Milestone M9: Minimalist Auto-Recognizing Proxy IP Manager (Webshare / Multi-Format / Drag-and-Drop)
- [x] Create pure-TS shared auto-recognizer `packages/shared/src/proxy-line-parser.ts` supporting `ip:port:user:pass` (Webshare/residential lists), `ip:port`, `user:pass@ip:port`, `[ipv6]:port:user:pass`, `{remark}`, `[refreshUrl]`, 12 URI schemes, Clash YAML, Surge `.conf`, and HTTPS subscriptions with `defaultProtocol` & deduplication
- [x] Wire `defaultProtocol` + `deduplicate` + `SecretVault` username/password stripping into `packages/proxy-core/src/parser.ts` and `DeckService.importProxyContent()` (zero plaintext credentials in `state.json` or IPC)
- [x] Simplify `ProxyPoolView.tsx` into a clean Apple 2-column Auto-Recognize Quick Import card (drag-and-drop / `.txt` upload + live masked preview table + one-click add) above the clean Proxy List, removing the 4-box engine banner and folding Chain Studio / Local Discovery / Mihomo Core into collapsed-by-default `<details>` panels (24/24 test files, 279/279 tests, 0 ESLint warnings, live Electron 45 smoke PASS — `94e7707`)

### Milestone M10: App UI Language Switcher (`中文 / EN`) & Explicit Opt-In Guest Profile Language (`en_US` / `zh_CN`)
- [x] Add explicit opt-in `zh_CN` support in `@claudedeck/shared` (`LocaleModeSchema`, `GeoAlignmentStateSchema` superRefine, `getDefaultLocaleForMode`, `isAllowedPosixLocaleForMode`, `isAllowedBrowserLangForMode`, `buildIsolatedGuestEnv`, `assertZeroHostEnvLeak`, `fleet-audit.ts`, `backup-crypto.ts`) while keeping default `en_US.UTF-8` strictly fail-closed against implicit host locale leaks
- [x] Wire opt-in `zh_CN` end-to-end through `packages/runtime-driver`, `packages/tunnel`, `guest/profile-netns-init.sh`, `guest/install-claude-guest.sh`, `DeckService`, and `CLAUDE.md`
- [x] Add zero-dependency `LocaleContext.tsx` (`中文 / EN`) switcher in sidebar footer + translate all 6 console views & modals (`App`, `ProfileFormModal`, `ProfilesView`, `ProxyPoolView`, `AccountPoolView`, `ActiveWorkbenchView`, `SecurityGuardrailsView`, `VncCanvasViewer`), add 3-option Guest Language selector (`en_US` / `auto-english-by-country` / `zh_CN`) with amber opt-in hint in `ProfileFormModal`, and verify 24/24 test files (289/289 tests), 0 ESLint warnings, and live Electron 45 smoke PASS (`916ce85`)

### Milestone M11: Project Rebrand to `Claude-VM` & Full Apple macOS Logo Suite
- [x] Generate & package Apple Sequoia squircle brand icon suite (`apps/desktop/assets/icon.png` 1024×1024 RGBA, `apps/desktop/assets/icon.icns` multi-res macOS bundle, `apps/desktop/public/logo.png` 512×512, matching crisp vector `apps/desktop/public/logo.svg`, and React `<BrandLogo />` component)
- [x] Wire `Claude-VM` branding & icons into Electron `app.setName('Claude-VM')`, macOS Dock (`app.dock.setIcon`), `BrowserWindow({ title: 'Claude-VM', icon })`, HTML title/favicons, sidebar `.brand-mark--logo`, isolated self-test page, CLI help/doctor, remote server banner, `README.md`, `CLAUDE.md`, and `package.json` while preserving `canonicalUserData` (`claudedeck-desktop`) for zero user data loss
- [x] Harden `sanitizeIsolatedUserAgent` & `scripts/smoke-electron.mjs` to strip and assert absence of `Claude-VM/*` tokens across Page & Web Worker User-Agents
- [x] Pass full Verify-First Gate (`build`, `typecheck`, `lint`, `test`, `smoke`, `bash -n`), commit Milestone M11, and relaunch live `Claude-VM` desktop app

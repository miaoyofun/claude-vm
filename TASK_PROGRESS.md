# ClaudeDeck Autonomous Task Progress Ledger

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
- [ ] Wire `WsVncBridge` lifecycle (start/stop + `vncWsUrl` + `vncAuthToken`) cleanly into `ProfileRuntimeManager` (`packages/runtime-driver`)
- [ ] Implement real RFC 6143 RFB 3.8 binary decoder (handshake, `ServerInit`, `SetPixelFormat`, Raw/CopyRect `FramebufferUpdate` pixel renderer, mouse/keyboard forwarding) in `VncCanvasViewer.tsx` + end-to-end binary test over `WsVncBridge`
- [ ] Build `AccountScheduler` (`packages/runtime-driver/src/account-scheduler.ts`) with `5h`/`7d` quota tracking, `balanced` & `priority-order` dispatch respecting Hard Invariants (skipping unverified egress / missing TZ / exhausted quota)
- [ ] Expose account quota & dispatch IPC (`ACCOUNTS_UPDATE_META`, `ACCOUNTS_DISPATCH_NEXT`) and add Account Pool & Quota Scheduler UI in `apps/desktop`
- [ ] Verify `pnpm run build && pnpm run typecheck && pnpm run lint && pnpm test`, self-review Hard Invariants, and commit M2

### Milestone M3: Real Mihomo SHA-256 Binary Installer & `@claudedeck/cli` (`claudedeck` CLI)
- [ ] Implement `installMihomoBinary()` in `packages/proxy-core/src/mihomo-installer.ts` (strict GitHub Releases HTTPS allowlist, SHA-256 verification, gzip extraction, `0o755` permissions, zero `process.env`, tested against local fixture server) + IPC `PROXIES_INSTALL_MIHOMO`
- [ ] Create `packages/cli` (`@claudedeck/cli`) providing `claudedeck list`, `claudedeck audit`, `claudedeck verify`, `claudedeck inspect`, `claudedeck dispatch`, and `claudedeck backup export|import` with full unit/CLI tests
- [ ] Verify `pnpm run build && pnpm run typecheck && pnpm run lint && pnpm test`, self-review Hard Invariants, and commit M3

### Milestone M4: Refactor `deck-service.ts`, Live Chromium Isolated Window CDP Proof, & Final Security/Code Audit
- [ ] Decompose `apps/desktop/src/main/deck-service.ts` (2,248 LOC -> modular `proxy-secrets.ts`, `subscription-fetcher.ts`, `deck-service.ts`)
- [ ] Upgrade `scripts/smoke-electron.mjs` to launch a REAL isolated anti-detect `BrowserWindow` against a local mock proxy + GeoIP server (`America/Los_Angeles`) and verify inside live Chromium: `Intl` timezone === `'America/Los_Angeles'`, `navigator.language === 'en-US'`, `window.claudedeck === undefined`, `screen.width` override, AND `clearProfilePartition` cookie wipe!
- [ ] Run parallel `security-auditor` + `code-reviewer` on the entire M1–M4 diff, fix all Critical/High/Important findings
- [ ] Run final full gate (`pnpm run build && pnpm run typecheck && pnpm run lint && pnpm test && pnpm run smoke`), update `TASK_PROGRESS.md`, and commit M4

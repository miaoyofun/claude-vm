import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Eraser,
  ExternalLink,
  Languages,
  Play,
  RefreshCw,
  Send,
  Terminal as TerminalIcon,
} from 'lucide-react';
import type { Terminal } from '@xterm/xterm';
import type { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import type {
  ClaudeDeckBridgeApi,
  GuestTerminalSessionSnapshot,
  Profile,
  RuntimeInstanceInfo,
} from '@claudedeck/shared';
import {
  ClipboardUnavailableError,
  copyConsoleTextToClipboard,
} from '../bridge/clipboard.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { TranslationDrawer, formatBridgeErrorMessage } from './TranslationDrawer.js';

export interface EmbeddedTerminalViewProps {
  profile: Profile;
  runtimeInfo: RuntimeInstanceInfo | null;
  api: ClaudeDeckBridgeApi;
  isVisible: boolean;
  isProfileBusy?: boolean;
  onLaunchProfile: (profileId: string) => void;
  redactHostPath?: (rawPath: string) => string;
  sanitizeErrorText?: (raw: string) => string;
}

function defaultRedactHostHome(rawPath: string): string {
  return rawPath
    .trim()
    .replace(/[\\/]+$/, '')
    .replace(/^\/Users\/[^/]+(?=\/|$)/i, '~')
    .replace(/^\/home\/[^/]+(?=\/|$)/i, '~')
    .replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/i, '~');
}

function defaultSanitizeTerminalError(raw: string): string {
  return raw
    .replace(/(?:\/Users\/|\/home\/|[A-Za-z]:\\Users\\)[^/\s\\'",;)}\]]+(?:[\\/][^\s'",;)}\]]*)*/gi, '[REDACTED_HOST_PATH]');
}

function supportsInteractiveXtermCanvas(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return false;
  }
  if (typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent)) {
    return false;
  }
  if (typeof HTMLCanvasElement === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  try {
    const probe = document.createElement('canvas');
    return Boolean(probe.getContext('2d'));
  } catch {
    return false;
  }
}

export function EmbeddedTerminalView({
  profile,
  runtimeInfo,
  api,
  isVisible,
  isProfileBusy = false,
  onLaunchProfile,
  redactHostPath = defaultRedactHostHome,
  sanitizeErrorText = defaultSanitizeTerminalError,
}: EmbeddedTerminalViewProps) {
  const { isEn, t } = useUiLanguage();
  const canManageTerminal = typeof api.manageGuestTerminal === 'function';
  const isRunning = profile.status === 'running';

  const [useFallbackMode, setUseFallbackMode] = useState<boolean>(
    () => !supportsInteractiveXtermCanvas(),
  );
  const [sessionSnapshot, setSessionSnapshot] = useState<GuestTerminalSessionSnapshot | null>(null);
  const [fallbackTranscript, setFallbackTranscript] = useState('');
  const [fallbackInput, setFallbackInput] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [terminalError, setTerminalError] = useState<string | null>(null);
  const [showTranslator, setShowTranslator] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [openingHostTerm, setOpeningHostTerm] = useState(false);
  const [hostTermFeedback, setHostTermFeedback] = useState<{
    tone: 'ok' | 'error';
    message: string;
    launcherPath: string | null;
  } | null>(null);

  const termContainerRef = useRef<HTMLDivElement | null>(null);
  const xtermHostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const sessionIdRef = useRef<string | null>(null);
  const attachedSessionIdRef = useRef<string | null>(null);
  const openReqSeqRef = useRef(0);
  const pendingPreInitChunksRef = useRef<Array<{ sessionId: string | null; data: string }>>([]);
  const profileIdRef = useRef(profile.id);
  profileIdRef.current = profile.id;
  const isRunningRef = useRef(isRunning);
  isRunningRef.current = isRunning;
  const isVisibleRef = useRef(isVisible);
  isVisibleRef.current = isVisible;
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        globalThis.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  const appendTranscript = useCallback((chunk: string) => {
    if (!chunk) return;
    setFallbackTranscript((prev) => (prev + chunk).slice(-32768));
  }, []);

  const writeToTerminal = useCallback(
    async (data: string) => {
      if (!canManageTerminal || !isRunningRef.current || !data) return;
      try {
        await api.manageGuestTerminal({
          action: 'write',
          profileId: profileIdRef.current,
          ...(sessionIdRef.current ? { sessionId: sessionIdRef.current } : {}),
          data,
        });
      } catch (err) {
        setTerminalError(
          sanitizeErrorText(
            formatBridgeErrorMessage(err, t('写入终端失败', 'Failed to write to terminal')),
          ),
        );
      }
    },
    [api, canManageTerminal, sanitizeErrorText, t],
  );

  // Initialize @xterm/xterm when interactive canvas is supported
  useEffect(() => {
    if (useFallbackMode) {
      return;
    }
    const hostEl = xtermHostRef.current;
    if (!hostEl) {
      return;
    }

    let cancelled = false;
    let term: Terminal | null = null;
    let fitAddon: FitAddon | null = null;
    let resizeObserver: ResizeObserver | null = null;
    let dataDisposable: { dispose(): void } | null = null;

    void (async () => {
      try {
        const [{ Terminal: XtermTerminal }, { FitAddon: XtermFitAddon }] = await Promise.all([
          import('@xterm/xterm'),
          import('@xterm/addon-fit'),
        ]);
        if (cancelled) return;

        term = new XtermTerminal({
          cols: 100,
          rows: 28,
          cursorBlink: true,
          fontSize: 13,
          lineHeight: 1.28,
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
          allowProposedApi: true,
          theme: {
            background: '#0d1017',
            foreground: '#e6edf3',
            cursor: '#38bdf8',
            cursorAccent: '#0d1017',
            selectionBackground: 'rgba(56, 189, 248, 0.28)',
            black: '#0d1017',
            red: '#ff7b72',
            green: '#3fb950',
            yellow: '#d29922',
            blue: '#58a6ff',
            magenta: '#bc8cff',
            cyan: '#39c5cf',
            white: '#e6edf3',
            brightBlack: '#6e7681',
            brightRed: '#ffa198',
            brightGreen: '#56d364',
            brightYellow: '#e3b341',
            brightBlue: '#79c0ff',
            brightMagenta: '#d2a8ff',
            brightCyan: '#56d4dd',
            brightWhite: '#ffffff',
          },
        });
        fitAddon = new XtermFitAddon();
        term.loadAddon(fitAddon);
        term.open(hostEl);
        try {
          fitAddon.fit();
        } catch {
          // Ignore fit error when container is initially hidden (0x0)
        }

        dataDisposable = term.onData((data) => {
          void writeToTerminal(data);
        });

        termRef.current = term;
        fitAddonRef.current = fitAddon;

        if (pendingPreInitChunksRef.current.length > 0) {
          const activeSid = sessionIdRef.current;
          const queuedOutput = pendingPreInitChunksRef.current
            .filter((item) => !activeSid || !item.sessionId || item.sessionId === activeSid)
            .map((item) => item.data)
            .join('');
          pendingPreInitChunksRef.current = [];
          if (queuedOutput) {
            term.write(queuedOutput);
          }
        }

        const initialCols = Math.max(20, Math.min(500, term.cols || 100));
        const initialRows = Math.max(6, Math.min(200, term.rows || 28));
        if (
          isRunningRef.current &&
          sessionIdRef.current &&
          canManageTerminal &&
          (initialCols !== 100 || initialRows !== 28)
        ) {
          void api
            .manageGuestTerminal({
              action: 'resize',
              profileId: profileIdRef.current,
              sessionId: sessionIdRef.current,
              cols: initialCols,
              rows: initialRows,
            })
            .catch(() => undefined);
        }

        if (typeof ResizeObserver !== 'undefined') {
          resizeObserver = new ResizeObserver(() => {
            if (!isVisibleRef.current || !termRef.current || !fitAddonRef.current) {
              return;
            }
            if (hostEl.clientWidth <= 0 || hostEl.clientHeight <= 0) {
              return;
            }
            try {
              fitAddonRef.current.fit();
              const cols = Math.max(20, Math.min(500, termRef.current.cols || 100));
              const rows = Math.max(6, Math.min(200, termRef.current.rows || 28));
              if (isRunningRef.current && sessionIdRef.current && canManageTerminal) {
                void api
                  .manageGuestTerminal({
                    action: 'resize',
                    profileId: profileIdRef.current,
                    sessionId: sessionIdRef.current,
                    cols,
                    rows,
                  })
                  .catch(() => undefined);
              }
            } catch {
              // Ignore transient resize race
            }
          });
          resizeObserver.observe(hostEl);
        }
      } catch {
        try {
          term?.dispose();
        } catch {
          // Ignore cleanup error
        }
        termRef.current = null;
        fitAddonRef.current = null;
        pendingPreInitChunksRef.current = [];
        if (!cancelled) {
          setUseFallbackMode(true);
        }
      }
    })();

    return () => {
      cancelled = true;
      resizeObserver?.disconnect();
      dataDisposable?.dispose();
      try {
        term?.dispose();
      } catch {
        // Ignore cleanup error
      }
      termRef.current = null;
      fitAddonRef.current = null;
    };
  }, [api, canManageTerminal, profile.id, useFallbackMode, writeToTerminal]);

  // Refit & focus xterm whenever keep-alive pane transitions back to visible
  useEffect(() => {
    if (!isVisible || useFallbackMode) return;
    const raf = globalThis.requestAnimationFrame(() => {
      const hostEl = xtermHostRef.current;
      if (!hostEl || hostEl.clientWidth <= 0 || hostEl.clientHeight <= 0) return;
      try {
        fitAddonRef.current?.fit();
        termRef.current?.focus();
        if (isRunningRef.current && sessionIdRef.current && termRef.current && canManageTerminal) {
          const cols = Math.max(20, Math.min(500, termRef.current.cols || 100));
          const rows = Math.max(6, Math.min(200, termRef.current.rows || 28));
          void api
            .manageGuestTerminal({
              action: 'resize',
              profileId: profile.id,
              sessionId: sessionIdRef.current,
              cols,
              rows,
            })
            .catch(() => undefined);
        }
      } catch {
        // Ignore
      }
    });
    return () => {
      globalThis.cancelAnimationFrame(raf);
    };
  }, [api, canManageTerminal, isVisible, profile.id, useFallbackMode]);

  // Subscribe to live Guest PTY output events
  useEffect(() => {
    const unsub = api.onGuestTerminalEvent?.((ev) => {
      if (ev.profileId !== profile.id) return;
      if (ev.sessionId && sessionIdRef.current && ev.sessionId !== sessionIdRef.current) {
        return;
      }
      if (ev.kind === 'data' && ev.data) {
        if (termRef.current) {
          termRef.current.write(ev.data);
        } else {
          pendingPreInitChunksRef.current.push({
            sessionId: ev.sessionId ?? null,
            data: ev.data,
          });
        }
        appendTranscript(ev.data);
      } else if (ev.kind === 'exit') {
        const exitNotice = `\r\n[PTY exited${
          ev.exitCode !== null && ev.exitCode !== undefined ? ` (code ${ev.exitCode})` : ''
        }]\r\n`;
        if (termRef.current) {
          termRef.current.write(exitNotice);
        } else {
          pendingPreInitChunksRef.current.push({
            sessionId: ev.sessionId ?? null,
            data: exitNotice,
          });
        }
        appendTranscript(exitNotice);
        sessionIdRef.current = null;
        attachedSessionIdRef.current = null;
        setSessionSnapshot((prev) =>
          prev ? { ...prev, running: false, sessionId: null } : null,
        );
      }
    });
    return () => {
      if (typeof unsub === 'function') {
        unsub();
      }
    };
  }, [api, appendTranscript, profile.id]);

  const openOrAttachTerminal = useCallback(
    async (forceReplay = false) => {
      if (!canManageTerminal || !isRunning) return;
      const reqSeq = ++openReqSeqRef.current;
      setConnecting(true);
      setTerminalError(null);
      try {
        const cols = Math.max(20, Math.min(500, termRef.current?.cols || 100));
        const rows = Math.max(6, Math.min(200, termRef.current?.rows || 28));
        const snap = await api.manageGuestTerminal({
          action: 'open',
          profileId: profile.id,
          cols,
          rows,
        });
        if (
          reqSeq !== openReqSeqRef.current ||
          profileIdRef.current !== profile.id ||
          !isRunningRef.current
        ) {
          return;
        }
        sessionIdRef.current = snap.sessionId;
        setSessionSnapshot(snap);

        if (
          snap.sessionId &&
          (forceReplay || attachedSessionIdRef.current !== snap.sessionId)
        ) {
          attachedSessionIdRef.current = snap.sessionId;
          if (termRef.current) {
            pendingPreInitChunksRef.current = [];
            if (snap.bufferedOutput) {
              termRef.current.reset();
              termRef.current.write(snap.bufferedOutput);
              setFallbackTranscript(snap.bufferedOutput);
            }
          } else if (snap.bufferedOutput) {
            // Replace any pre-open chunks so bufferedOutput initial snapshot is never replayed twice
            pendingPreInitChunksRef.current = [
              { sessionId: snap.sessionId, data: snap.bufferedOutput },
            ];
            setFallbackTranscript(snap.bufferedOutput);
          } else {
            pendingPreInitChunksRef.current = pendingPreInitChunksRef.current.filter(
              (item) => !item.sessionId || item.sessionId === snap.sessionId,
            );
          }
        }
      } catch (err) {
        if (reqSeq === openReqSeqRef.current && profileIdRef.current === profile.id) {
          setTerminalError(
            sanitizeErrorText(
              formatBridgeErrorMessage(err, t('连接隔离终端失败', 'Failed to attach Guest PTY')),
            ),
          );
        }
      } finally {
        if (reqSeq === openReqSeqRef.current && profileIdRef.current === profile.id) {
          setConnecting(false);
        }
      }
    },
    [api, canManageTerminal, isRunning, profile.id, sanitizeErrorText, t],
  );

  // Reset per-profile state on profile switch and auto-attach when running
  useEffect(() => {
    openReqSeqRef.current += 1;
    pendingPreInitChunksRef.current = [];
    sessionIdRef.current = null;
    attachedSessionIdRef.current = null;
    setConnecting(false);
    setSessionSnapshot(null);
    setFallbackTranscript('');
    setFallbackInput('');
    setTerminalError(null);
    setHostTermFeedback(null);
    termRef.current?.reset();
  }, [profile.id]);

  useEffect(() => {
    if (!isRunning) {
      openReqSeqRef.current += 1;
      pendingPreInitChunksRef.current = [];
      sessionIdRef.current = null;
      attachedSessionIdRef.current = null;
      setConnecting(false);
      setSessionSnapshot((prev) => (prev ? { ...prev, running: false, sessionId: null } : null));
      return;
    }
    void openOrAttachTerminal(false);
  }, [isRunning, openOrAttachTerminal]);

  const handleClearTerminal = () => {
    pendingPreInitChunksRef.current = [];
    termRef.current?.clear();
    setFallbackTranscript('');
  };

  const handleRunClaudeQuick = () => {
    void writeToTerminal('claude\r');
  };

  const handleFallbackSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!isRunning) return;
    const cmd = fallbackInput;
    setFallbackInput('');
    void writeToTerminal(`${cmd}\r`);
  };

  const handleOpenHostTerminal = async () => {
    if (openingHostTerm) return;
    if (typeof api.openHostTerminal !== 'function') {
      setHostTermFeedback({
        tone: 'error',
        message: 'Current Electron bridge does not expose openHostTerminal.',
        launcherPath: null,
      });
      return;
    }
    setOpeningHostTerm(true);
    setHostTermFeedback(null);
    try {
      const res = await api.openHostTerminal(profile.id);
      if (profileIdRef.current === profile.id) {
        setHostTermFeedback({
          tone: 'ok',
          message: t(
            '已在宿主机终端启动净室 Claude Code 会话',
            'Launched clean-room Claude Code session in host terminal',
          ),
          launcherPath: res.launcherPath ? redactHostPath(res.launcherPath) : null,
        });
      }
    } catch (err) {
      const rawMsg = formatBridgeErrorMessage(
        err,
        t('无法打开宿主机终端', 'Failed to open host terminal'),
      );
      if (profileIdRef.current === profile.id) {
        setHostTermFeedback({
          tone: 'error',
          message: sanitizeErrorText(rawMsg),
          launcherPath: null,
        });
      }
    } finally {
      setOpeningHostTerm(false);
    }
  };

  const handleCopyLaunchCmd = async () => {
    if (!runtimeInfo?.claudeCodeLaunchCmd) return;
    try {
      await copyConsoleTextToClipboard(runtimeInfo.claudeCodeLaunchCmd);
      if (copyTimerRef.current !== null) {
        globalThis.clearTimeout(copyTimerRef.current);
      }
      setCopiedCmd(true);
      copyTimerRef.current = globalThis.setTimeout(() => {
        copyTimerRef.current = null;
        setCopiedCmd(false);
      }, 2200);
    } catch (err) {
      setCopiedCmd(false);
      setTerminalError(
        err instanceof ClipboardUnavailableError
          ? t('剪贴板 API 不可用', 'Clipboard API unavailable')
          : formatBridgeErrorMessage(err),
      );
    }
  };

  const workspaceUser =
    sessionSnapshot?.workspaceUser ?? profile.fingerprint.guestUsers.workspaceUser;

  return (
    <div className="embedded-terminal-shell" data-testid="embedded-terminal-view">
      {/* Compact Single-Row Top Toolbar */}
      <div className="et-toolbar" data-testid="embedded-terminal-toolbar">
        <div className="badge-row">
          <TerminalIcon size={14} aria-hidden="true" />
          <span
            className={sessionSnapshot?.running ? 'badge badge--ok mono' : 'badge mono'}
            data-testid="embedded-terminal-session-badge"
          >
            <span
              className={
                sessionSnapshot?.running ? 'status-dot status-dot--ok' : 'status-dot'
              }
              aria-hidden="true"
            />
            {workspaceUser}@{profile.fingerprint.hostname}
          </span>
          <span className="badge mono">:{profile.proxy.dedicatedMixedPort}</span>
        </div>

        <div className="toolbar-group">
          <button
            type="button"
            className="btn btn--sm btn--primary"
            data-testid="embedded-terminal-run-claude-btn"
            disabled={!isRunning || connecting || isProfileBusy}
            onClick={handleRunClaudeQuick}
          >
            <Play size={11} aria-hidden="true" />
            {t('启动 claude', 'Run claude')}
          </button>

          <button
            type="button"
            className="btn btn--sm"
            data-testid="embedded-terminal-reconnect-btn"
            disabled={!isRunning || connecting || isProfileBusy}
            onClick={() => void openOrAttachTerminal(true)}
          >
            <RefreshCw size={12} aria-hidden="true" />
            {t('重连终端', 'Reconnect')}
          </button>

          <button
            type="button"
            className="btn btn--sm"
            data-testid="embedded-terminal-clear-btn"
            onClick={handleClearTerminal}
          >
            <Eraser size={12} aria-hidden="true" />
            {t('清屏', 'Clear')}
          </button>

          <button
            type="button"
            className="pill-btn"
            data-testid="embedded-terminal-translator-btn"
            aria-pressed={showTranslator}
            onClick={() => setShowTranslator((prev) => !prev)}
          >
            <Languages size={12} aria-hidden="true" />
            {t('翻译', 'Translate')}
          </button>

          {runtimeInfo?.claudeCodeLaunchCmd ? (
            <button
              type="button"
              className="btn btn--sm"
              data-testid="copy-claude-code-cmd-btn"
              onClick={() => void handleCopyLaunchCmd()}
              title={t('复制净室终端启动命令', 'Copy clean-room CLI launch command')}
            >
              {copiedCmd ? (
                <>
                  <Check size={12} aria-hidden="true" />
                  {t('已复制', 'Copied')}
                </>
              ) : (
                <>
                  <Copy size={12} aria-hidden="true" />
                  {t('复制命令', 'Copy Cmd')}
                </>
              )}
            </button>
          ) : null}

          {profile.runtimeMode !== 'remote-vps' && profile.runtimeMode !== 'preview-sandbox' ? (
            <button
              type="button"
              className="btn btn--sm"
              data-testid="open-host-terminal-btn"
              disabled={openingHostTerm || isProfileBusy || !isRunning}
              onClick={() => void handleOpenHostTerminal()}
            >
              <ExternalLink size={12} aria-hidden="true" />
              {openingHostTerm
                ? t('启动中...', 'Opening...')
                : isEn
                  ? 'Open in Host Terminal'
                  : '在宿主机终端打开'}
            </button>
          ) : null}
        </div>
      </div>

      {hostTermFeedback ? (
        <div
          role={hostTermFeedback.tone === 'error' ? 'alert' : 'status'}
          data-testid="host-terminal-feedback"
          className={
            hostTermFeedback.tone === 'error' ? 'alert alert--error' : 'alert alert--ok'
          }
          style={{ margin: '0.4rem 0.65rem 0' }}
        >
          {hostTermFeedback.tone === 'error' ? (
            <AlertTriangle size={15} aria-hidden="true" />
          ) : (
            <CheckCircle2 size={15} aria-hidden="true" />
          )}
          <span style={{ flex: 1 }}>
            {hostTermFeedback.message}
            {hostTermFeedback.launcherPath ? (
              <>
                {' · '}
                <code className="mono">{hostTermFeedback.launcherPath}</code>
              </>
            ) : null}
          </span>
        </div>
      ) : null}

      {terminalError ? (
        <div role="alert" className="alert alert--error" style={{ margin: '0.4rem 0.65rem 0' }}>
          <AlertTriangle size={15} aria-hidden="true" />
          <span style={{ flex: 1 }}>{terminalError}</span>
          <button type="button" className="btn btn--sm" onClick={() => setTerminalError(null)}>
            {t('关闭', 'Dismiss')}
          </button>
        </div>
      ) : null}

      {showTranslator ? (
        <div className="et-translator-slot" data-testid="embedded-terminal-translator-drawer">
          <div className="sr-only" role="note">
            {t(
              '交互式 TUI 保持零标准输出注入（保护 ANSI 光标与 diff 布局）；可在此编写中文提示词转英文并一键注入终端',
              'Interactive TUI keeps zero stdout injection (preserving ANSI cursor & diff layout); compose Chinese prompts to English and send directly into PTY.',
            )}
          </div>
          <TranslationDrawer
            profileId={profile.id}
            profileName={profile.name}
            surface="claude-code"
            api={api}
            compact={true}
            allowSettingsModal={true}
            onSendTranslatedInput={
              isRunning
                ? (englishText, submit) => {
                    void writeToTerminal(submit ? `${englishText}\r` : englishText);
                  }
                : undefined
            }
          />
        </div>
      ) : null}

      {/* Main Xterm / Fallback PTY Stage */}
      <div
        ref={termContainerRef}
        className="embedded-terminal-stage"
        data-testid="embedded-terminal-stage"
      >
        {useFallbackMode ? (
          <div className="et-fallback">
            <pre
              className="et-fallback__transcript mono"
              data-testid="embedded-terminal-fallback"
            >
              {fallbackTranscript ||
                t(
                  `[净室终端就绪] ${workspaceUser}@${profile.fingerprint.hostname}:/workspace/projects$ `,
                  `[Clean-Room PTY Ready] ${workspaceUser}@${profile.fingerprint.hostname}:/workspace/projects$ `,
                )}
            </pre>
            <form className="et-fallback__form" onSubmit={handleFallbackSubmit}>
              <input
                type="text"
                className="input input--mono et-fallback__input"
                data-testid="embedded-terminal-fallback-input"
                aria-label={t('终端命令输入', 'Terminal command input')}
                placeholder={t('输入命令后按 Enter 发送至隔离 PTY...', 'Type command and press Enter...')}
                disabled={!isRunning}
                value={fallbackInput}
                onChange={(e) => setFallbackInput(e.target.value)}
              />
              <button
                type="submit"
                className="btn btn--sm btn--primary"
                data-testid="embedded-terminal-fallback-send-btn"
                disabled={!isRunning || fallbackInput.length === 0}
              >
                <Send size={12} aria-hidden="true" />
                {t('发送', 'Send')}
              </button>
            </form>
          </div>
        ) : (
          <div ref={xtermHostRef} className="et-xterm-host" />
        )}

        {!isRunning ? (
          <div
            className="et-stopped-overlay"
            data-testid="embedded-terminal-stopped-overlay"
            role="status"
          >
            <div className="et-stopped-overlay__card">
              <TerminalIcon size={22} aria-hidden="true" />
              <strong>{t('实例未运行', 'Instance Stopped')}</strong>
              <button
                type="button"
                className="btn btn--success"
                data-testid="embedded-terminal-launch-btn"
                disabled={isProfileBusy}
                onClick={() => onLaunchProfile(profile.id)}
              >
                <Play size={13} aria-hidden="true" />
                {t('启动实例', 'Start Instance')}
              </button>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

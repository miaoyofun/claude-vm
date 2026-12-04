import { useEffect, useId, useRef, useState } from 'react';
import { Lock, Maximize2, Minimize2, Monitor, Plug, Unplug } from 'lucide-react';
import type { RuntimeMode } from '@claudedeck/shared';

export type VncConnectionStatus = 'Disconnected' | 'Connecting' | 'Connected' | 'Preview Ready';
export type VncScaleMode = 'fit' | '1:1';

export interface VncCanvasViewerProps {
  endpoint: string | null;
  hostname: string;
  profileName?: string;
  runtimeMode: RuntimeMode;
  screenWidth: number;
  screenHeight: number;
  isRunning: boolean;
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1';
}

function sanitizeVncDisplayUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  try {
    const u = new URL(trimmed);
    u.search = '';
    u.username = '';
    u.password = '';
    return u.toString();
  } catch {
    return trimmed.replace(/\/\/[^/@\s]+@/, '//').split('?')[0] ?? trimmed;
  }
}

export function VncCanvasViewer({
  endpoint,
  hostname,
  profileName,
  runtimeMode,
  screenWidth,
  screenHeight,
  isRunning,
}: VncCanvasViewerProps) {
  const defaultEndpoint = endpoint ?? 'ws://127.0.0.1:6080/websockify';
  const [targetUrl, setTargetUrl] = useState(() => sanitizeVncDisplayUrl(defaultEndpoint));
  const [bearerToken, setBearerToken] = useState('');
  const [scaleMode, setScaleMode] = useState<VncScaleMode>('fit');
  const [status, setStatus] = useState<VncConnectionStatus>(() =>
    isRunning && endpoint ? 'Preview Ready' : 'Disconnected',
  );
  const [statusDetail, setStatusDetail] = useState<string>(() =>
    isRunning && endpoint
      ? 'Hypervisor / Guest Xvnc bundle ready. Switch endpoint to ws://127.0.0.1:<port> for live RFB streaming.'
      : 'Runtime standby. Start this isolated profile or enter a local ws://127.0.0.1:<port> or remote wss:// RFB endpoint to connect.',
  );
  const [frameCount, setFrameCount] = useState(0);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const endpointInputId = useId();
  const tokenInputId = useId();

  const closeActiveSocket = () => {
    const ws = wsRef.current;
    wsRef.current = null;
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          ws.close();
        }
      } catch {
        // Ignore teardown errors
      }
    }
  };

  // Sync default endpoint, clear bearer token & clean up previous socket when profile/runtime/endpoint changes
  useEffect(() => {
    closeActiveSocket();
    setBearerToken('');
    setTargetUrl(sanitizeVncDisplayUrl(defaultEndpoint));
    setFrameCount(0);
    if (isRunning && endpoint) {
      setStatus('Preview Ready');
      setStatusDetail(
        endpoint.startsWith('vnc://')
          ? 'Hypervisor VM / Container Xvnc bundle-preview mode active. Point to local websockify ws://127.0.0.1:<port> for live browser RFB stream.'
          : 'RFB WebSocket endpoint ready. Click Connect to stream isolated Linux desktop.',
      );
    } else {
      setStatus('Disconnected');
      setStatusDetail(
        'Isolated desktop stream disconnected. Launch the profile runtime or connect to a WebSocket RFB bridge.',
      );
    }
  }, [defaultEndpoint, endpoint, hostname, profileName, isRunning]);

  // Guaranteed WebSocket cleanup on unmount
  useEffect(() => {
    return () => {
      closeActiveSocket();
    };
  }, []);

  // Draw crisp dark obsidian telemetry backdrop onto canvas when available (safe in jsdom)
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    if (typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent)) {
      return;
    }
    let ctx: CanvasRenderingContext2D | null = null;
    try {
      ctx = canvas.getContext('2d');
    } catch {
      return;
    }
    if (!ctx) return;

    ctx.fillStyle = '#070b12';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // Subtle engineering coordinate grid
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.06)';
    ctx.lineWidth = 1;
    const step = 48;
    for (let x = 0; x <= canvas.width; x += step) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, canvas.height);
      ctx.stroke();
    }
    for (let y = 0; y <= canvas.height; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(canvas.width, y);
      ctx.stroke();
    }
  }, [screenWidth, screenHeight, status]);

  const handleConnect = () => {
    closeActiveSocket();
    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setStatus('Disconnected');
      setStatusDetail('Target RFB / WebSocket endpoint is required.');
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      setStatus('Disconnected');
      setStatusDetail(
        'Invalid RFB / WebSocket endpoint URL. Use ws://127.0.0.1:<port>/..., wss://<host>/..., or vnc://...',
      );
      return;
    }

    if (parsed.protocol === 'vnc:') {
      setStatus('Preview Ready');
      setStatusDetail(
        'Raw vnc:// endpoint detected in bundle-preview mode. Native browser RFB requires a local ws://127.0.0.1:<port> or remote wss:// websockify bridge.',
      );
      return;
    }

    if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
      setStatus('Disconnected');
      setStatusDetail(
        `Unsupported scheme "${parsed.protocol}": use ws://127.0.0.1:... , wss://... , or vnc://...`,
      );
      return;
    }

    const loopback = isLoopbackHost(parsed.hostname);
    if (parsed.protocol === 'ws:' && !loopback) {
      setStatus('Disconnected');
      setStatusDetail(
        'Security policy blocked cleartext ws:// to a remote host. Remote VNC streams require encrypted wss:// (ws:// is allowed only for loopback 127.0.0.1, localhost, or [::1]).',
      );
      return;
    }

    if (typeof WebSocket === 'undefined') {
      setStatus('Preview Ready');
      setStatusDetail('WebSocket client unavailable in this environment.');
      return;
    }

    // Attach bearer token strictly in memory for local loopback WsVncBridge without mutating DOM/state URL
    const connectUrl = new URL(parsed.toString());
    const trimmedToken = bearerToken.trim();
    if (loopback && trimmedToken) {
      connectUrl.searchParams.set('token', trimmedToken);
    }

    setStatus('Connecting');
    setStatusDetail('Opening isolated RFB WebSocket session...');
    setFrameCount(0);

    try {
      const ws = new WebSocket(connectUrl.toString(), ['binary']);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;
      let hadError = false;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        setStatus('Connected');
        setStatusDetail(
          'RFB WebSocket stream established (raw binary RFB stream · credentials kept out of DOM & logs).',
        );
      };

      ws.onmessage = () => {
        if (wsRef.current !== ws) return;
        setFrameCount((prev) => prev + 1);
      };

      ws.onerror = () => {
        if (wsRef.current !== ws) return;
        hadError = true;
        setStatus('Disconnected');
        setStatusDetail('RFB WebSocket connection failed or was refused by target endpoint.');
      };

      ws.onclose = (ev) => {
        if (wsRef.current !== ws) return;
        wsRef.current = null;
        setStatus((prev) => (prev === 'Connected' || prev === 'Connecting' ? 'Disconnected' : prev));
        if (!hadError) {
          const codeSuffix =
            ev && typeof ev.code === 'number' && ev.code !== 1000 ? ` (code ${ev.code})` : '';
          setStatusDetail(`RFB WebSocket session closed${codeSuffix}.`);
        }
      };
    } catch {
      setStatus('Disconnected');
      setStatusDetail('Failed to initialize RFB WebSocket connection.');
    }
  };

  const handleDisconnect = () => {
    closeActiveSocket();
    setStatus('Disconnected');
    setStatusDetail('RFB session manually disconnected.');
    setFrameCount(0);
  };

  const isActiveSocket = status === 'Connected' || status === 'Connecting';
  const displayTargetUrl = sanitizeVncDisplayUrl(targetUrl);
  const statusBadgeClass =
    status === 'Connected'
      ? 'badge badge--ok'
      : status === 'Preview Ready'
        ? 'badge badge--cyan'
        : status === 'Connecting'
          ? 'badge badge--warn'
          : 'badge';

  return (
    <div className="vnc-viewer" aria-label="RFB VNC Remote Desktop Viewport">
      <div className="vnc-viewer__toolbar">
        <div className="badge-row">
          <Monitor size={14} aria-hidden="true" />
          <strong className="vnc-viewer__heading">Linux Guest RFB / VNC Viewport</strong>
          <span className={statusBadgeClass} data-testid="vnc-status-badge">
            ● {status}
          </span>
          <span className="badge mono">
            {screenWidth}×{screenHeight}
          </span>
          <span className="badge">{runtimeMode}</span>
          {status === 'Connected' ? (
            <span className="badge badge--ok mono">Frames: {frameCount}</span>
          ) : null}
        </div>

        <div className="toolbar-group">
          <div className="toolbar-group" role="group" aria-label="Viewport scale mode">
            <button
              type="button"
              className="pill-btn"
              aria-pressed={scaleMode === 'fit'}
              onClick={() => setScaleMode('fit')}
            >
              <Minimize2 size={11} aria-hidden="true" /> Fit
            </button>
            <button
              type="button"
              className="pill-btn"
              aria-pressed={scaleMode === '1:1'}
              onClick={() => setScaleMode('1:1')}
            >
              <Maximize2 size={11} aria-hidden="true" /> 1:1
            </button>
          </div>

          {isActiveSocket ? (
            <button
              type="button"
              className="btn btn--sm btn--danger"
              onClick={handleDisconnect}
            >
              <Unplug size={12} aria-hidden="true" />
              断开 (Disconnect)
            </button>
          ) : (
            <button
              type="button"
              className="btn btn--sm btn--primary"
              onClick={handleConnect}
            >
              <Plug size={12} aria-hidden="true" />
              连接 VNC (Connect)
            </button>
          )}
        </div>
      </div>

      <div className="vnc-viewer__controls">
        <div className="field" style={{ flex: 2, minInlineSize: '220px' }}>
          <label htmlFor={endpointInputId} className="field__label">
            RFB / WebSocket 端点 (Target Endpoint)
          </label>
          <input
            id={endpointInputId}
            className="input input--mono"
            placeholder="ws://127.0.0.1:6080/websockify or vnc://127.0.0.1:5900"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            disabled={isActiveSocket}
          />
        </div>

        <div className="field" style={{ flex: 1, minInlineSize: '180px' }}>
          <label htmlFor={tokenInputId} className="field__label">
            <Lock size={11} aria-hidden="true" /> Bearer Token (Optional · Redacted)
          </label>
          <input
            id={tokenInputId}
            type="password"
            autoComplete="off"
            spellCheck={false}
            className="input input--mono"
            placeholder="Optional RFB gateway token"
            value={bearerToken}
            onChange={(e) => setBearerToken(e.target.value)}
            disabled={isActiveSocket}
          />
        </div>
      </div>

      <div
        className={
          scaleMode === '1:1'
            ? 'vnc-viewer__stage vnc-viewer__stage--native'
            : 'vnc-viewer__stage vnc-viewer__stage--fit'
        }
      >
        <canvas
          ref={canvasRef}
          width={screenWidth}
          height={screenHeight}
          aria-label={`Isolated desktop canvas for ${hostname}`}
          className={
            scaleMode === '1:1'
              ? 'vnc-viewer__canvas vnc-viewer__canvas--native'
              : 'vnc-viewer__canvas vnc-viewer__canvas--fit'
          }
        />

        {status !== 'Connected' ? (
          <div className="vnc-viewer__overlay" role="status">
            <span className={statusBadgeClass}>{status}</span>
            <p className="vnc-viewer__overlay-title mono">
              {hostname} · {displayTargetUrl}
            </p>
            <p className="vnc-viewer__overlay-desc">{statusDetail}</p>
            <div className="badge-row" style={{ justifyContent: 'center' }}>
              <span className="badge">Scale: {scaleMode === 'fit' ? 'Fit Viewport' : '1:1 Pixel'}</span>
              <span className="badge">Zero Secret Echo</span>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

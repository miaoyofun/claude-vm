// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

// Ensure classic JSX transform fallback works even if invoked via root vitest config without plugin-react
(globalThis as Record<string, unknown>).React = React;

import { App, formatBridgeErrorMessage } from './App.js';
import { copyConsoleTextToClipboard } from './bridge/clipboard.js';
import {
  getBridgeApi,
  resetMockBridgeForTesting,
  validateMountPathClientPreview,
} from './bridge/mock-bridge.js';
import { AccountPoolView } from './components/AccountPoolView.js';
import {
  ActiveWorkbenchView,
  buildRedactedDiagnosticSnapshot,
  redactHostHomeForDisplay,
  sanitizeDiagnosticText,
} from './components/ActiveWorkbenchView.js';
import {
  EmbeddedBrowserView,
  redactBrowserDisplayUrl,
  resolveOmniboxInputToUrl,
} from './components/EmbeddedBrowserView.js';
import { EmbeddedTerminalView } from './components/EmbeddedTerminalView.js';
import { ModalDialog } from './components/ModalDialog.js';
import { ProfileFormModal } from './components/ProfileFormModal.js';
import { ProfilesView } from './components/ProfilesView.js';
import { ProxyPoolView } from './components/ProxyPoolView.js';
import { SecurityGuardrailsView } from './components/SecurityGuardrailsView.js';
import { VncCanvasViewer } from './components/VncCanvasViewer.js';
import { VncPopoutView } from './components/VncPopoutView.js';
import { LocaleProvider } from './i18n/LocaleContext.js';
import type {
  AccountDispatchDecision,
  ClaudeDeckBridgeApi,
  EmbeddedBrowserStateSnapshot,
  FingerprintIdentity,
  FleetAuditReport,
  JailedMountDirEntry,
  JailedMountFilePreview,
  Profile,
  ProxiesStateSnapshot,
  ProxyNode,
  RefreshProxySourceResult,
  VerifyAllProfilesEgressResult,
} from '@claudedeck/shared';

beforeAll(() => {
  if (typeof HTMLDialogElement !== 'undefined') {
    if (!HTMLDialogElement.prototype.showModal) {
      HTMLDialogElement.prototype.showModal = function showModalPolyfill(this: HTMLDialogElement) {
        this.setAttribute('open', '');
      };
    }
    if (!HTMLDialogElement.prototype.close) {
      HTMLDialogElement.prototype.close = function closePolyfill(
        this: HTMLDialogElement,
        returnValue?: string,
      ) {
        if (returnValue !== undefined) {
          this.returnValue = returnValue;
        }
        this.removeAttribute('open');
        this.dispatchEvent(new Event('close'));
      };
    }
  }
});

const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard');

function stubNavigatorClipboard(writeText?: (text: string) => Promise<void>) {
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: writeText ? { writeText } : undefined,
  });
}

beforeEach(() => {
  delete window.claudedeck;
  resetMockBridgeForTesting();
  try {
    window.localStorage.removeItem('claudedeck:color-scheme');
    window.localStorage.removeItem('claudedeck:ui-lang');
    window.localStorage.setItem('claudedeck:onboarding-dismissed-v1', '1');
  } catch {
    // ignore
  }
  document.documentElement.lang = '';
  document.head.querySelector('meta[name="color-scheme"]')?.remove();
  if (originalClipboardDescriptor) {
    Object.defineProperty(navigator, 'clipboard', originalClipboardDescriptor);
  } else {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: undefined,
    });
  }
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  try {
    window.localStorage.removeItem('claudedeck:color-scheme');
    window.localStorage.removeItem('claudedeck:ui-lang');
    window.localStorage.removeItem('claudedeck:onboarding-dismissed-v1');
  } catch {
    // ignore
  }
  document.documentElement.lang = '';
  document.head.querySelector('meta[name="color-scheme"]')?.remove();
  if (originalClipboardDescriptor) {
    Object.defineProperty(navigator, 'clipboard', originalClipboardDescriptor);
  } else {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: undefined,
    });
  }
});

describe('Claude-VM Desktop Console UI', () => {
  it('renders navigation rail, validates forbidden mount paths instantly in native <dialog>, and launches isolated workbench tabs', async () => {
    render(<App />);

    expect(screen.getByText('Claude-VM')).toBeTruthy();
    expect(screen.getByRole('navigation', { name: /Primary Console Navigation/i })).toBeTruthy();
    expect(screen.getByText('环境管理')).toBeTruthy();
    expect(screen.getByText('代理与链路')).toBeTruthy();
    expect(screen.getByText('隔离工作台')).toBeTruthy();
    expect(screen.getByText('安全基线说明')).toBeTruthy();

    const seedBtn = await screen.findByRole('button', {
      name: /一键创建演示代理与示例环境/i,
    });
    fireEvent.click(seedBtn);

    await waitFor(() => {
      expect(screen.getByRole('region', { name: 'Isolated Claude Profiles' })).toBeTruthy();
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /\+ 新建隔离环境/i }));

    expect(
      screen.getByText(/Timezone: Auto-aligned from Proxy Exit IP \(Mandatory\)/i),
    ).toBeTruthy();
    expect(screen.getByText(/Locale: en_US\.UTF-8 \(Locked/i)).toBeTruthy();

    const mountPathInput = screen.getByLabelText(/宿主机项目路径/i);
    fireEvent.change(mountPathInput, { target: { value: '~/.ssh' } });
    expect((await screen.findByRole('alert')).textContent).toMatch(/dot-directories|forbidden/i);

    fireEvent.change(mountPathInput, { target: { value: '/' } });
    expect((await screen.findByRole('alert')).textContent).toMatch(/forbidden/i);

    fireEvent.change(mountPathInput, { target: { value: '/workspace-host/acme-portal' } });
    const aliasInput = screen.getByLabelText(/容器内别名/i);
    fireEvent.change(aliasInput, { target: { value: 'acme-portal' } });
    fireEvent.click(screen.getByRole('button', { name: /添加挂载 \(Add Mount\)/i }));

    expect(await screen.findByText('/workspace/projects/acme-portal')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /取消 \(Cancel\)/i }));

    const launchBtn = screen.getByRole('button', { name: /启动 \(Launch\)/i });
    fireEvent.click(launchBtn);

    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'Workbench Views' })).toBeTruthy();
    });

    const codeNavBtn = screen.getByTestId('workbench-nav-claude-code');
    fireEvent.click(codeNavBtn);
    expect(codeNavBtn.getAttribute('aria-current')).toBe('page');

    const overviewNavBtn = screen.getByTestId('workbench-nav-overview');
    fireEvent.click(overviewNavBtn);
    expect(overviewNavBtn.getAttribute('aria-current')).toBe('page');

    await waitFor(() => {
      expect(screen.getAllByText('America/Los_Angeles').length).toBeGreaterThan(0);
      expect(screen.getAllByText('en_US.UTF-8').length).toBeGreaterThan(0);
      expect(screen.getByText('proxy-bound')).toBeTruthy();
      expect(screen.getByText('egress-verified')).toBeTruthy();
      expect(screen.getByText('tz-locale-aligned')).toBeTruthy();
      expect(screen.getByText('mounts-jailed')).toBeTruthy();
      expect(screen.getByText('env-sanitized')).toBeTruthy();
    });
  });

  it('builds multi-hop proxy chains in Proxy Pool Studio and inspects Security Guardrails', async () => {
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /代理与链路/i }));
    expect(await screen.findByRole('region', { name: 'Proxy Pool Nodes' })).toBeTruthy();

    const relaySelect = screen.getByLabelText(/第 1 跳：中转入口/i) as HTMLSelectElement;
    const exitSelect = screen.getByLabelText(/第 2 跳：落地出口/i) as HTMLSelectElement;
    expect(relaySelect.options.length).toBeGreaterThanOrEqual(3);

    fireEvent.change(screen.getByLabelText(/链路名称/i), {
      target: { value: 'SG-Transit-to-US-Comcast' },
    });
    fireEvent.change(relaySelect, { target: { value: relaySelect.options[1]!.value } });
    fireEvent.change(exitSelect, { target: { value: exitSelect.options[2]!.value } });
    fireEvent.click(screen.getByRole('button', { name: /合成链路 \(Save Chain\)/i }));

    expect(await screen.findByText('SG-Transit-to-US-Comcast')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /安全基线说明/i }));
    const headerBadge = await screen.findByTestId('guardrails-header-badge');
    await waitFor(() => {
      expect(headerBadge.textContent).toMatch(/Guardrail Warnings/i);
      expect(headerBadge.className).toContain('badge--warn');
    });
    expect(screen.getByText(/Unverified Egress/i)).toBeTruthy();
  });

  it('prevents double onClose in ModalDialog and supports 3-hop chains, SSH PEM, VLESS, and localeMode select', async () => {
    const onCloseSpy = vi.fn();
    const { rerender, unmount } = render(
      <ModalDialog open={true} title="Test Modal" onClose={onCloseSpy}>
        <p>Body</p>
      </ModalDialog>,
    );
    // Programmatic close from parent (e.g. Cancel button setting open=false) must NOT trigger onClose a second time
    rerender(
      <ModalDialog open={false} title="Test Modal" onClose={onCloseSpy}>
        <p>Body</p>
      </ModalDialog>,
    );
    expect(onCloseSpy).toHaveBeenCalledTimes(0);

    rerender(
      <ModalDialog open={true} title="Test Modal" onClose={onCloseSpy}>
        <p>Body</p>
      </ModalDialog>,
    );
    fireEvent.click(screen.getByRole('button', { name: /Close modal/i }));
    expect(onCloseSpy).toHaveBeenCalledTimes(1);
    unmount();

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    // Verify localeMode select in ProfileFormModal
    fireEvent.click(screen.getByRole('button', { name: /\+ 新建隔离环境/i }));
    const localeSelect = screen.getByLabelText(/英文语言策略/i) as HTMLSelectElement;
    expect(localeSelect.value).toBe('en_US');
    fireEvent.change(localeSelect, { target: { value: 'auto-english-by-country' } });
    expect(localeSelect.value).toBe('auto-english-by-country');
    fireEvent.click(screen.getByRole('button', { name: /取消 \(Cancel\)/i }));

    // Navigate to Proxy Pool -> Manual Proxy modal -> verify modal-scoped error, VLESS, and SSH PEM
    fireEvent.click(screen.getByRole('button', { name: /代理与链路/i }));
    fireEvent.click(await screen.findByRole('button', { name: /手动节点 \(Manual Proxy\)/i }));

    const manualDialog = screen.getByRole('dialog', { name: /添加手动代理节点/i });
    fireEvent.click(within(manualDialog).getByRole('button', { name: /保存节点 \(Add Node\)/i }));
    expect(within(manualDialog).getByRole('alert').textContent).toMatch(/请填写完整节点名称/);

    const protoSelect = within(manualDialog).getByLabelText(/协议类型/i) as HTMLSelectElement;
    expect(Array.from(protoSelect.options).map((o) => o.value)).toContain('vless');

    fireEvent.change(protoSelect, { target: { value: 'ssh' } });
    expect(within(manualDialog).getByLabelText(/SSH 私钥 PEM/i)).toBeTruthy();

    fireEvent.change(within(manualDialog).getByLabelText(/节点名称/i), {
      target: { value: 'JP-Bastion-SSH' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/服务器地址/i), {
      target: { value: 'jp-bastion.example.net' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/端口/i), {
      target: { value: '22' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/SSH 私钥 PEM/i), {
      target: { value: '-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----' },
    });
    fireEvent.click(within(manualDialog).getByRole('button', { name: /保存节点 \(Add Node\)/i }));

    await waitFor(() => {
      expect(screen.getByText('JP-Bastion-SSH')).toBeTruthy();
    });

    // Add a 3rd hop in Chain Studio and build a 3-hop chain
    fireEvent.click(screen.getByRole('button', { name: /添加跳点/i }));
    const hop1 = screen.getByLabelText(/第 1 跳：中转入口/i) as HTMLSelectElement;
    const hop2 = screen.getByLabelText(/第 2 跳：中间中转/i) as HTMLSelectElement;
    const hop3 = screen.getByLabelText(/第 3 跳：落地出口/i) as HTMLSelectElement;

    fireEvent.change(screen.getByLabelText(/链路名称/i), {
      target: { value: 'Three-Hop-Chain' },
    });
    fireEvent.change(hop1, { target: { value: hop1.options[1]!.value } });
    fireEvent.change(hop2, { target: { value: hop2.options[3]!.value } });
    fireEvent.change(hop3, { target: { value: hop3.options[2]!.value } });
    fireEvent.click(screen.getByRole('button', { name: /合成链路 \(Save Chain\)/i }));

    expect(await screen.findByText('Three-Hop-Chain')).toBeTruthy();
    expect(screen.getByText('3 跳')).toBeTruthy();
  });

  it('supports batch selection, tiling 2 profiles side-by-side, and encrypted .cdeck backup export/import modals', async () => {
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    // Clone to get 2 profiles
    fireEvent.click(screen.getByRole('button', { name: /克隆 \(Clone\)/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01 (Clone)')).toBeTruthy();
    });

    // Select 1st profile -> Batch toolbar appears; Tile 2 Selected must be disabled
    const firstCheckbox = screen.getByLabelText('Select profile Claude-US-Residential-01');
    fireEvent.click(firstCheckbox);

    const batchBar = await screen.findByRole('region', { name: 'Batch Profile Actions' });
    const tileBtn = within(batchBar).getByRole('button', {
      name: /并排双开窗口/i,
    }) as HTMLButtonElement;
    expect(tileBtn.disabled).toBe(true);

    // Select 2nd profile -> Tile 2 Selected becomes enabled
    const secondCheckbox = screen.getByLabelText('Select profile Claude-US-Residential-01 (Clone)');
    fireEvent.click(secondCheckbox);
    expect(tileBtn.disabled).toBe(false);

    // Trigger side-by-side tiling
    fireEvent.click(tileBtn);
    await waitFor(() => {
      expect(screen.getByText(/已并排双开 2 个独立反关联隔离窗口/i)).toBeTruthy();
    });

    // Open Export Encrypted Backup .cdeck modal
    fireEvent.click(within(batchBar).getByRole('button', { name: /导出加密备份 \.cdeck/i }));
    const exportDialog = screen.getByRole('dialog', { name: /导出加密备份 \.cdeck/i });
    expect(within(exportDialog).getByText(/宿主机项目挂载路径/i)).toBeTruthy();

    // Short passphrase must show validation error
    const exportPassInput = within(exportDialog).getByLabelText(/备份加密口令/i);
    fireEvent.change(exportPassInput, { target: { value: 'short' } });
    fireEvent.click(within(exportDialog).getByRole('button', { name: /生成加密 \.cdeck 备份/i }));
    expect(within(exportDialog).getByRole('alert').textContent).toMatch(/至少为 8 位/);

    // Valid passphrase generates encrypted .cdeck payload
    fireEvent.change(exportPassInput, { target: { value: 'deck-backup-pass-2026' } });
    fireEvent.click(within(exportDialog).getByRole('button', { name: /生成加密 \.cdeck 备份/i }));

    const payloadTextarea = (await within(exportDialog).findByLabelText(
      /加密 \.cdeck JSON 载荷/i,
    )) as HTMLTextAreaElement;
    expect(payloadTextarea.value).toContain('"format":"claudedeck-backup"');
    const exportedPayload = payloadTextarea.value;

    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    stubNavigatorClipboard(writeTextMock);
    fireEvent.click(within(exportDialog).getByRole('button', { name: /一键复制 \.cdeck/i }));
    expect(await within(exportDialog).findByText(/已复制 \(Copied\)/i)).toBeTruthy();
    expect(writeTextMock).toHaveBeenCalledWith(exportedPayload);
    fireEvent.click(within(exportDialog).getByRole('button', { name: /关闭 \(Close\)/i }));

    // Re-opening Export Backup modal confirms passphrase & exported payload were cleared on close
    fireEvent.click(within(batchBar).getByRole('button', { name: /导出加密备份 \.cdeck/i }));
    const reopenedExportDialog = screen.getByRole('dialog', { name: /导出加密备份 \.cdeck/i });
    expect(
      (within(reopenedExportDialog).getByLabelText(/备份加密口令/i) as HTMLInputElement).value,
    ).toBe('');
    expect(within(reopenedExportDialog).queryByLabelText(/加密 \.cdeck JSON 载荷/i)).toBeNull();
    fireEvent.click(within(reopenedExportDialog).getByRole('button', { name: /关闭 \(Close\)/i }));

    // Open Import .cdeck Backup modal
    fireEvent.click(screen.getByRole('button', { name: /导入 \.cdeck 备份/i }));
    const importDialog = screen.getByRole('dialog', { name: /导入加密 \.cdeck 备份/i });

    // Wrong passphrase must fail decryption with clear alert
    fireEvent.change(within(importDialog).getByLabelText(/备份解密口令/i), {
      target: { value: 'wrong-passphrase-999' },
    });
    fireEvent.change(within(importDialog).getByLabelText(/粘贴 \.cdeck 加密 JSON 载荷/i), {
      target: { value: exportedPayload },
    });
    fireEvent.click(within(importDialog).getByRole('button', { name: /确认解密导入/i }));
    expect((await within(importDialog).findByRole('alert')).textContent).toMatch(
      /Failed to decrypt backup/i,
    );

    // Correct passphrase + Regenerate Fingerprints succeeds and imports 2 fresh profiles
    fireEvent.change(within(importDialog).getByLabelText(/备份解密口令/i), {
      target: { value: 'deck-backup-pass-2026' },
    });
    fireEvent.click(within(importDialog).getByLabelText(/重新生成全部硬件指纹/i));
    fireEvent.click(within(importDialog).getByRole('button', { name: /确认解密导入/i }));

    await waitFor(() => {
      expect(within(importDialog).getByText(/成功导入 2 个隔离环境/i)).toBeTruthy();
    });
    fireEvent.click(within(importDialog).getByRole('button', { name: /关闭 \(Close\)/i }));

    await waitFor(() => {
      expect(screen.getByText('Total Profiles: 4')).toBeTruthy();
    });
  });

  it('discovers local proxy clients, handles encrypted disabled badge, shows Mihomo guide, and imports Surge (.conf)', async () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /代理与链路/i }));
    expect(await screen.findByRole('region', { name: 'Proxy Pool Nodes' })).toBeTruthy();

    // Verify Mihomo install guide bar, official release URL & Pure-Node fallback badge
    await waitFor(() => {
      expect(screen.getByText('brew install mihomo')).toBeTruthy();
      expect(screen.getByText(/Pure-Node HTTP\/SOCKS5 回退桥接已激活/)).toBeTruthy();
      expect(screen.getByText('https://github.com/MetaCubeX/mihomo/releases/latest')).toBeTruthy();
    });

    // Scan local proxy clients
    fireEvent.click(screen.getByRole('button', { name: /扫描本机配置/i }));
    await waitFor(() => {
      expect(screen.getByText('Clash Verge Rev')).toBeTruthy();
      expect(screen.getByText('FlClash (Encrypted Vault)')).toBeTruthy();
    });

    // Encrypted client has disabled badge button
    const encryptedBtn = screen.getByRole('button', {
      name: /加密配置 · 不支持直读/i,
    }) as HTMLButtonElement;
    expect(encryptedBtn.disabled).toBe(true);

    // 1-click import Clash Verge Rev
    const importButtons = screen.getAllByRole('button', { name: /^导入 \(Import\)$/i });
    expect(importButtons.length).toBeGreaterThanOrEqual(1);
    fireEvent.click(importButtons[0]!);

    await waitFor(() => {
      expect(screen.getByText('Verge · US-SJC Residential')).toBeTruthy();
    });

    // Open Import Modal and import Surge (.conf)
    fireEvent.click(screen.getByRole('button', { name: /导入订阅 \/ YAML \/ Surge \/ URI/i }));
    const importDialog = screen.getByRole('dialog', { name: /导入代理池配置/i });
    fireEvent.change(within(importDialog).getByLabelText(/导入格式/i), {
      target: { value: 'surge-import' },
    });
    fireEvent.click(within(importDialog).getByRole('button', { name: /填入 Surge 示例模板/i }));
    fireEvent.click(within(importDialog).getByRole('button', { name: /确认导入 \(Import Nodes\)/i }));

    await waitFor(() => {
      expect(screen.getByText('US-SJC-Surge-Static')).toBeTruthy();
    });
  });

  it('launches isolated anti-detect window with telemetry, renders VncCanvasViewer, and browses Jailed Project File Explorer', async () => {
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    // Create a profile with an authorized project mount
    fireEvent.click(screen.getByRole('button', { name: /\+ 新建隔离环境/i }));
    const profileDialog = screen.getByRole('dialog', { name: /新建隔离环境/i });
    fireEvent.change(within(profileDialog).getByLabelText(/环境名称/i), {
      target: { value: 'Mounted-Workspace-01' },
    });
    const proxySelect = within(profileDialog).getByLabelText(
      /目标节点 \/ 代理链/i,
    ) as HTMLSelectElement;
    fireEvent.change(proxySelect, { target: { value: proxySelect.options[1]!.value } });

    fireEvent.change(within(profileDialog).getByLabelText(/宿主机项目路径/i), {
      target: { value: '/workspace-host/acme-portal' },
    });
    fireEvent.change(within(profileDialog).getByLabelText(/容器内别名/i), {
      target: { value: 'acme-portal' },
    });
    fireEvent.click(within(profileDialog).getByRole('button', { name: /添加挂载 \(Add Mount\)/i }));
    expect(await within(profileDialog).findByText('/workspace/projects/acme-portal')).toBeTruthy();

    fireEvent.click(within(profileDialog).getByRole('button', { name: /创建隔离环境/i }));

    await waitFor(() => {
      expect(screen.getByText('Mounted-Workspace-01')).toBeTruthy();
    });

    // Launch the newly created mounted profile (2nd Launch button in table)
    const launchBtns = screen.getAllByRole('button', { name: /启动 \(Launch\)/i });
    fireEvent.click(launchBtns[1]!);

    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'Workbench Views' })).toBeTruthy();
    });

    // Verify streamlined VncCanvasViewer on Claude Desktop view (collapsed advanced inputs by default)
    expect(screen.getByText(/Linux Guest RFB \/ VNC Viewport/i)).toBeTruthy();
    await waitFor(() => {
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Preview Ready/);
    });
    const advDetails = screen.getByTestId('vnc-advanced-settings-details') as HTMLDetailsElement;
    expect(advDetails.open).toBe(false);
    const tokenInput = screen.getByLabelText(/Bearer Token/i) as HTMLInputElement;
    fireEvent.change(tokenInput, { target: { value: 'super-secret-rfb-token-xyz' } });
    // Secret token must never echo into DOM text content
    expect(document.body.textContent).not.toContain('super-secret-rfb-token-xyz');

    const nativeScaleBtn = screen.getByRole('button', { name: /1:1/i });
    fireEvent.click(nativeScaleBtn);
    expect(nativeScaleBtn.getAttribute('aria-pressed')).toBe('true');

    // Switch to Workbench Overview to exercise external isolated window controls & Jailed Project File Explorer
    fireEvent.click(screen.getByTestId('workbench-nav-overview'));
    fireEvent.click(screen.getByRole('button', { name: /打开 Claude\.ai 独立隔离窗口/i }));
    const telemetryStrip = await screen.findByRole('status', {
      name: 'Isolated Window Live Telemetry',
    });
    expect(telemetryStrip.textContent).toContain('persist:claudedeck-');
    expect(telemetryStrip.textContent).toContain('Locale: en-US');
    expect(telemetryStrip.textContent).toContain('CDP Overrides: Active');
    expect(telemetryStrip.textContent).toContain('Proxy Port: :');

    // Close Isolated Window and confirm telemetry disappears
    fireEvent.click(screen.getByRole('button', { name: /关闭独立窗口/i }));
    await waitFor(() => {
      expect(
        screen.queryByRole('status', { name: 'Isolated Window Live Telemetry' }),
      ).toBeNull();
    });

    // Explore Jailed Project File Explorer in Overview
    const mountBtn = await screen.findByRole('button', {
      name: /\/workspace\/projects\/acme-portal/i,
    });
    fireEvent.click(mountBtn);

    await waitFor(() => {
      expect(screen.getByText(/Host path redacted · Jailed read-only explorer/i)).toBeTruthy();
      expect(screen.getByRole('button', { name: /README\.md/i })).toBeTruthy();
    });

    // Click README.md -> read-only monospace preview loads
    fireEvent.click(screen.getByRole('button', { name: /README\.md/i }));
    await waitFor(() => {
      expect(screen.getByText('/workspace/projects/acme-portal/README.md')).toBeTruthy();
      expect(screen.getByText(/Jailed workspace project mounted at/i)).toBeTruthy();
    });

    // Navigate into nested src/assets folder and inspect binary file badge
    fireEvent.click(screen.getByRole('button', { name: /^src\b/i }));
    fireEvent.click(await screen.findByRole('button', { name: /^assets\b/i }));
    fireEvent.click(await screen.findByRole('button', { name: /banner\.png/i }));
    await waitFor(() => {
      expect(screen.getByText('BINARY')).toBeTruthy();
      expect(screen.getByText(/二进制文件不支持纯文本预览/i)).toBeTruthy();
    });
  });

  it('renders Host Runtime Capabilities Matrix and Fleet Isolation Audit Dashboard in SecurityGuardrailsView', async () => {
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /安全基线说明/i }));

    // Verify Host Runtime Capabilities Matrix
    await waitFor(() => {
      expect(screen.getByText(/OS\/Arch: darwin\/arm64/i)).toBeTruthy();
      expect(screen.getByText('Native Isolated Anti-Detect Window')).toBeTruthy();
      expect(screen.getByText('Lima Linux VM (limactl)')).toBeTruthy();
      expect(screen.getByText('Docker Container Engine')).toBeTruthy();
      expect(screen.getByText('Native Linux NetNS')).toBeTruthy();
      expect(screen.getByText('Windows WSL2')).toBeTruthy();
    });

    // Verify Fleet Isolation Audit Dashboard shows warning finding & warning header badge
    const scoreBadge = await screen.findByTestId('fleet-audit-score');
    expect(scoreBadge.textContent).toMatch(/%/);
    expect(screen.getByTestId('guardrails-header-badge').textContent).toMatch(/Guardrail Warnings/i);
    expect(screen.getByText('geo-alignment')).toBeTruthy();
    expect(screen.getByText(/failed geo\/locale alignment/i)).toBeTruthy();

    // Trigger Re-run Fleet Audit button
    fireEvent.click(screen.getByRole('button', { name: /重新执行全队列审计/i }));
    await waitFor(() => {
      expect(screen.getByTestId('fleet-audit-score').textContent).toMatch(/Checks/);
    });

    // Verify egress on profile and confirm Fleet Audit reaches 100% with 0 findings and green header badge
    fireEvent.click(screen.getByRole('button', { name: /环境管理/i }));
    fireEvent.click(await screen.findByRole('button', { name: /测出口 \(Verify IP & TZ\)/i }));
    await waitFor(() => {
      expect(screen.getByText(/出口验证通过/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /安全基线说明/i }));
    await waitFor(() => {
      expect(screen.getByTestId('fleet-audit-score').textContent).toContain('100%');
      expect(screen.getByTestId('guardrails-header-badge').textContent).toMatch(
        /All Guardrails Enforced/i,
      );
      expect(screen.getByTestId('guardrails-header-badge').className).toContain('badge--ok');
      expect(screen.getByText(/零防关联碰撞、零策略告警/i)).toBeTruthy();
    });
  });

  it('rejects remote cleartext ws:// in VncCanvasViewer, attaches local token in-memory with zero DOM echo, preserves onerror detail, and resets on profile change', () => {
    const wsInstances: Array<{
      url: string;
      protocols: string | string[] | undefined;
      binaryType: string;
      readyState: number;
      send: ReturnType<typeof vi.fn>;
      close: ReturnType<typeof vi.fn>;
      onopen: (() => void) | null;
      onmessage: ((ev: unknown) => void) | null;
      onerror: (() => void) | null;
      onclose: ((ev: { code?: number }) => void) | null;
    }> = [];

    class MockWebSocket {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSING = 2;
      static readonly CLOSED = 3;

      url: string;
      protocols: string | string[] | undefined;
      binaryType = 'blob';
      readyState = MockWebSocket.CONNECTING;
      send = vi.fn();
      close = vi.fn(() => {
        this.readyState = MockWebSocket.CLOSED;
      });
      onopen: (() => void) | null = null;
      onmessage: ((ev: unknown) => void) | null = null;
      onerror: (() => void) | null = null;
      onclose: ((ev: { code?: number }) => void) | null = null;

      constructor(url: string, protocols?: string | string[]) {
        this.url = url;
        this.protocols = protocols;
        wsInstances.push(this);
      }
    }

    const originalWebSocket = globalThis.WebSocket;
    (globalThis as unknown as { WebSocket: unknown }).WebSocket = MockWebSocket;

    try {
      const { rerender } = render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-ALPHA"
          profileName="Profile-A"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      const endpointInput = screen.getByLabelText(/RFB \/ WebSocket 端点/i) as HTMLInputElement;
      const tokenInput = screen.getByLabelText(/Bearer Token/i) as HTMLInputElement;

      // 1. Remote cleartext ws:// must be rejected without opening a WebSocket
      fireEvent.change(endpointInput, { target: { value: 'ws://remote-vps.example.net:6080/vnc' } });
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      expect(wsInstances).toHaveLength(0);
      expect(screen.getByText(/Security policy blocked cleartext ws:\/\//i)).toBeTruthy();

      // 2. Query parameters & userinfo in typed endpoint must NEVER echo in DOM text
      fireEvent.change(endpointInput, {
        target: { value: 'ws://user:pw-hidden@127.0.0.1:6080/vnc?token=url-secret-leak' },
      });
      expect(document.body.textContent).not.toContain('url-secret-leak');
      expect(document.body.textContent).not.toContain('pw-hidden');

      // 3. Localhost connection attaches bearer token strictly in-memory via ?token= and sends NO JSON frame
      fireEvent.change(endpointInput, { target: { value: 'ws://127.0.0.1:6080/vnc' } });
      fireEvent.change(tokenInput, { target: { value: 'bridge-secret-token-99' } });
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));

      expect(wsInstances).toHaveLength(1);
      const localWs = wsInstances[0]!;
      expect(localWs.url).toBe('ws://127.0.0.1:6080/vnc?token=bridge-secret-token-99');
      expect(localWs.protocols).toEqual(['binary']);
      expect(document.body.textContent).not.toContain('bridge-secret-token-99');

      localWs.readyState = MockWebSocket.OPEN;
      act(() => {
        localWs.onopen?.();
      });
      expect(localWs.send).not.toHaveBeenCalled();

      // 4. Renaming profileName keeps active socket open; changing hostname disconnects & clears override token
      rerender(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-ALPHA"
          profileName="Profile-B"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );
      expect(localWs.close).toHaveBeenCalledTimes(0);

      rerender(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-BETA"
          profileName="Profile-B"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );
      expect(localWs.close).toHaveBeenCalledTimes(1);
      expect(tokenInput.value).toBe('');

      // 5. Cleartext ws://[::1] is blocked (matching CSP3), while ws://localhost is permitted and preserves ws.onerror across ws.onclose
      fireEvent.change(endpointInput, { target: { value: 'ws://[::1]:6080/vnc' } });
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      expect(wsInstances).toHaveLength(1);
      expect(screen.getByText(/Security policy blocked cleartext ws:\/\//i)).toBeTruthy();

      fireEvent.change(endpointInput, { target: { value: 'ws://localhost:6080/vnc' } });
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      expect(wsInstances).toHaveLength(2);
      const localhostWs = wsInstances[1]!;
      expect(localhostWs.url).toBe('ws://localhost:6080/vnc');

      act(() => {
        localhostWs.onerror?.();
        localhostWs.onclose?.({ code: 1006 });
      });

      expect(
        screen.getByText(/RFB WebSocket connection failed or was refused by target endpoint/i),
      ).toBeTruthy();

      // 6. Remote wss:// is also permitted
      fireEvent.change(endpointInput, { target: { value: 'wss://secure-vps.example.net/vnc' } });
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      expect(wsInstances).toHaveLength(3);
      expect(wsInstances[2]!.url).toBe('wss://secure-vps.example.net/vnc');
    } finally {
      (globalThis as unknown as { WebSocket: unknown }).WebSocket = originalWebSocket;
    }
  });

  it('shows real clipboard error notices instead of false Copied status in ProfilesView and ProxyPoolView', async () => {
    stubNavigatorClipboard(vi.fn().mockRejectedValue(new Error('Clipboard permission denied')));

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    // ProfilesView Export Backup clipboard rejection
    fireEvent.click(screen.getByLabelText('Select profile Claude-US-Residential-01'));
    const batchBar = await screen.findByRole('region', { name: 'Batch Profile Actions' });
    fireEvent.click(within(batchBar).getByRole('button', { name: /导出加密备份 \.cdeck/i }));
    const exportDialog = screen.getByRole('dialog', { name: /导出加密备份 \.cdeck/i });

    fireEvent.change(within(exportDialog).getByLabelText(/备份加密口令/i), {
      target: { value: 'deck-pass-clipboard-test' },
    });
    fireEvent.click(within(exportDialog).getByRole('button', { name: /生成加密 \.cdeck 备份/i }));
    await within(exportDialog).findByLabelText(/加密 \.cdeck JSON 载荷/i);

    fireEvent.click(within(exportDialog).getByRole('button', { name: /一键复制 \.cdeck/i }));
    expect((await within(exportDialog).findByRole('alert')).textContent).toMatch(
      /Clipboard copy failed: Clipboard permission denied/i,
    );
    expect(within(exportDialog).queryByText(/已复制 \(Copied\)/i)).toBeNull();
    fireEvent.click(within(exportDialog).getByRole('button', { name: /关闭 \(Close\)/i }));

    // ProxyPoolView Brew command clipboard rejection
    fireEvent.click(screen.getByRole('button', { name: /代理与链路/i }));
    const copyBrewBtn = await screen.findByRole('button', { name: /复制命令/i });
    fireEvent.click(copyBrewBtn);
    expect((await screen.findByRole('alert')).textContent).toMatch(
      /Clipboard copy failed: Clipboard permission denied/i,
    );
    expect(screen.queryByText(/已复制/)).toBeNull();
  });

  it('keeps jailed explorer dir/file loading states independent and disables workbench Launch/Stop while busy', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxyState = await baseApi.importProxyContent({
      sourceName: 'Test Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
    });
    const profile = await baseApi.createProfile({
      name: 'Explorer-Race-Profile',
      group: 'QA',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [
        { hostPath: '/workspace-host/race-app', guestAlias: 'race-app', readOnly: true },
      ],
    });
    await baseApi.startProfileRuntime(profile.id);
    const runningProfiles = await baseApi.listProfiles();

    let resolveFileRead!: (val: JailedMountFilePreview) => void;
    const pendingFileRead = new Promise<JailedMountFilePreview>((resolve) => {
      resolveFileRead = resolve;
    });
    let resolveSubDir!: (val: JailedMountDirEntry[]) => void;
    const pendingSubDir = new Promise<JailedMountDirEntry[]>((resolve) => {
      resolveSubDir = resolve;
    });

    let dirCallCount = 0;
    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      listJailedMountDir: vi.fn(async (): Promise<JailedMountDirEntry[]> => {
        dirCallCount += 1;
        if (dirCallCount === 1) {
          return [
            { name: 'src', guestPath: '/workspace/projects/race-app/src', kind: 'dir', size: 0 },
            {
              name: 'README.md',
              guestPath: '/workspace/projects/race-app/README.md',
              kind: 'file',
              size: 120,
            },
          ];
        }
        return pendingSubDir;
      }),
      readJailedMountFile: vi.fn(async () => pendingFileRead),
    };

    const { rerender } = render(
      <ActiveWorkbenchView
        profiles={runningProfiles}
        selectedProfileId={profile.id}
        busyProfileIds={new Set([profile.id])}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
      />,
    );

    // Header Stop button must be disabled while profile is busy
    const stopBtn = screen.getByRole('button', {
      name: /停止实例 \(Stop Runtime\)/i,
    }) as HTMLButtonElement;
    expect(stopBtn.disabled).toBe(true);

    rerender(
      <ActiveWorkbenchView
        profiles={runningProfiles}
        selectedProfileId={profile.id}
        busyProfileIds={new Set()}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
      />,
    );
    expect(stopBtn.disabled).toBe(false);

    // Load root directory directly in Overview Jailed Project File Explorer
    fireEvent.click(
      await screen.findByRole('button', { name: /\/workspace\/projects\/race-app/i }),
    );
    await screen.findByRole('button', { name: /README\.md/i });

    // Start slow file read -> file loading spinner appears
    fireEvent.click(screen.getByRole('button', { name: /README\.md/i }));
    expect(screen.getByText(/正在加载文件只读预览/i)).toBeTruthy();

    // Navigate into src/ while file read is still in flight -> file spinner clears immediately
    fireEvent.click(screen.getByRole('button', { name: /^src\b/i }));
    expect(screen.getByText(/正在读取目录/i)).toBeTruthy();
    expect(screen.queryByText(/正在加载文件只读预览/i)).toBeNull();

    // Resolve stale file read from root dir -> must be ignored without overwriting preview
    resolveFileRead({
      guestAlias: 'race-app',
      guestPath: '/workspace/projects/race-app/README.md',
      size: 120,
      isBinary: false,
      truncated: false,
      textContent: 'STALE ROOT FILE CONTENT',
    });

    // Resolve subdirectory listing -> dir spinner clears cleanly and stale file content never appears
    resolveSubDir([
      {
        name: 'index.ts',
        guestPath: '/workspace/projects/race-app/src/index.ts',
        kind: 'file',
        size: 64,
      },
    ]);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /index\.ts/i })).toBeTruthy();
    });
    expect(screen.queryByText(/正在读取目录/i)).toBeNull();
    expect(screen.queryByText(/正在加载文件只读预览/i)).toBeNull();
    expect(screen.queryByText('STALE ROOT FILE CONTENT')).toBeNull();
  });

  it('shows empty-filter state & hidden-selection indicator in ProfilesView and skips already-running/stopped profiles in batch actions', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const startSpy = vi.spyOn(baseApi, 'startProfileRuntime');
    const stopSpy = vi.spyOn(baseApi, 'stopProfileRuntime');
    window.claudedeck = baseApi;

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    // Clone to get 2 profiles
    fireEvent.click(screen.getByRole('button', { name: /克隆 \(Clone\)/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01 (Clone)')).toBeTruthy();
    });

    // Launch only the first profile
    const launchBtns = screen.getAllByRole('button', { name: /启动 \(Launch\)/i });
    fireEvent.click(launchBtns[0]!);
    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'Workbench Views' })).toBeTruthy();
    });
    startSpy.mockClear();
    stopSpy.mockClear();

    // Return to Profiles view and select both profiles (1 running + 1 stopped)
    fireEvent.click(screen.getByRole('button', { name: /环境管理/i }));
    fireEvent.click(screen.getByLabelText('Select profile Claude-US-Residential-01'));
    fireEvent.click(screen.getByLabelText('Select profile Claude-US-Residential-01 (Clone)'));

    // Filter to non-matching query -> empty-filter message AND hidden selection indicator appear
    const searchInput = screen.getByLabelText('Search isolated profiles');
    fireEvent.change(searchInput, { target: { value: 'no-such-profile-xyz' } });
    expect(
      screen.getByText(/No profiles match the current search or group filter/i),
    ).toBeTruthy();
    expect(screen.getByText(/2 Hidden by Filter/i)).toBeTruthy();

    // Reset filter
    fireEvent.click(screen.getByRole('button', { name: /重置筛选 \(Reset Filters\)/i }));
    expect(
      within(screen.getByRole('region', { name: 'Isolated Claude Profiles' })).getByText(
        'Claude-US-Residential-01',
      ),
    ).toBeTruthy();

    // Batch Launch with 1 running + 1 stopped must ONLY call startProfileRuntime once (for stopped)
    const batchBar = screen.getByRole('region', { name: 'Batch Profile Actions' });
    fireEvent.click(within(batchBar).getByRole('button', { name: /批量启动 \(Batch Launch\)/i }));
    await waitFor(() => {
      expect(screen.getByText(/已跳过 1 个运行中环境/i)).toBeTruthy();
    });
    expect(startSpy).toHaveBeenCalledTimes(1);

    // Stop one profile, then Batch Stop both -> must ONLY call stopProfileRuntime once
    const stopBtns = screen.getAllByRole('button', { name: /停止 \(Stop\)/i });
    fireEvent.click(stopBtns[0]!);
    await waitFor(() => {
      expect(screen.getByText(/隔离环境实例已安全停止/i)).toBeTruthy();
    });
    stopSpy.mockClear();

    fireEvent.click(within(batchBar).getByRole('button', { name: /批量停止 \(Batch Stop\)/i }));
    await waitFor(() => {
      expect(screen.getByText(/已跳过 1 个已停止环境/i)).toBeTruthy();
    });
    expect(stopSpy).toHaveBeenCalledTimes(1);
  });

  it('hides Pure-Node fallback badge when Mihomo is installed, shows non-encrypted unimportable reason, and prunes deleted hopIds in ProxyPoolView', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const initialProxies = await baseApi.importProxyContent({
      sourceName: 'Removable Source',
      kind: 'uri-list',
      contentOrUrl: [
        'vless://3b219a01-9f30-4e82-9a11-77a9e0011223@sg-relay.example.net:443#SG-Relay',
        'socks5://u:p@us-sjc.example.net:1080#US-Exit',
      ].join('\n'),
    });

    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      getMihomoInstallInfo: vi.fn(async () => ({
        installed: true,
        binaryPath: '/opt/homebrew/bin/mihomo',
        platform: 'darwin',
        arch: 'arm64',
        recommendedAssetName: 'mihomo-darwin-arm64.gz',
        recommendedReleaseUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest',
        targetInstallPath: '/usr/local/bin/mihomo',
        brewCommand: 'brew install mihomo',
      })),
      discoverLocalProxyClients: vi.fn(async () => [
        {
          id: 'local-empty-yaml',
          clientName: 'Clash Verge Rev',
          profileName: 'Empty.yaml',
          configPath: '~/profiles/empty.yaml',
          format: 'clash-yaml' as const,
          importable: false,
          estimatedNodeCount: 0,
          reason: 'No valid proxy nodes found',
        },
      ]),
    };

    const onUpdated = vi.fn();
    const { rerender } = render(
      <ProxyPoolView proxiesState={initialProxies} api={customApi} onProxiesUpdated={onUpdated} />,
    );

    await waitFor(() => {
      expect(screen.getByText('Mihomo 内核已安装')).toBeTruthy();
    });
    expect(screen.queryByText(/Pure-Node HTTP\/SOCKS5 回退桥接已激活/)).toBeNull();

    // Non-encrypted unimportable client shows client.reason instead of encrypted text
    fireEvent.click(screen.getByRole('button', { name: /扫描本机配置/i }));
    const disabledBtn = (await screen.findByRole('button', {
      name: /No valid proxy nodes found/i,
    })) as HTMLButtonElement;
    expect(disabledBtn.disabled).toBe(true);
    expect(screen.queryByText(/加密配置 · 不支持直读/i)).toBeNull();

    // Select node in hop 1, then remove all nodes -> hopIds pruned cleanly
    const hop1 = screen.getByLabelText(/第 1 跳：中转入口/i) as HTMLSelectElement;
    fireEvent.change(hop1, { target: { value: initialProxies.nodes[0]!.id } });
    expect(hop1.value).toBe(initialProxies.nodes[0]!.id);

    rerender(
      <ProxyPoolView
        proxiesState={{ ...initialProxies, sources: [], nodes: [] }}
        api={customApi}
        onProxiesUpdated={onUpdated}
      />,
    );
    await waitFor(() => {
      expect(hop1.value).toBe('');
    });
  });

  it('guards SecurityGuardrailsView Fleet Audit against stale async responses and shows critical header badge on collisions', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    let callNum = 0;
    let resolveSlow!: (r: FleetAuditReport) => void;
    let resolveFast!: (r: FleetAuditReport) => void;
    const slowP = new Promise<FleetAuditReport>((resolve) => {
      resolveSlow = resolve;
    });
    const fastP = new Promise<FleetAuditReport>((resolve) => {
      resolveFast = resolve;
    });
    const seqApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      runFleetIsolationAudit: vi.fn(() => {
        callNum += 1;
        return callNum === 1 ? slowP : fastP;
      }),
    };

    const emptyProxies = {
      sources: [],
      nodes: [],
      chains: [],
      mihomoRunning: false,
      mihomoBinaryPath: null,
    };

    const sampleAuditProfile = await baseApi.createProfile({
      name: 'Audit-Seq-Profile',
      group: 'Audit',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });

    const { rerender } = render(
      <SecurityGuardrailsView profiles={[]} proxiesState={emptyProxies} api={seqApi} />,
    );
    expect(callNum).toBe(1);
    expect(screen.getByTestId('guardrails-header-badge').textContent).toMatch(/Auditing/i);

    // Unchanged security fingerprint (bare array reference update) MUST NOT re-trigger fleet audit
    rerender(<SecurityGuardrailsView profiles={[]} proxiesState={emptyProxies} api={seqApi} />);
    expect(callNum).toBe(1);

    // Changing security-relevant profile fields triggers audit #2 while audit #1 is still in flight
    rerender(
      <SecurityGuardrailsView
        profiles={[sampleAuditProfile]}
        proxiesState={emptyProxies}
        api={seqApi}
      />,
    );
    expect(callNum).toBe(2);

    // Newer audit #2 resolves first with a CRITICAL collision finding
    resolveFast({
      auditedAt: new Date().toISOString(),
      totalProfiles: 2,
      passedChecks: 8,
      totalChecks: 10,
      scorePercent: 80,
      findings: [
        {
          id: 'collision-hostname-1',
          severity: 'critical',
          category: 'fingerprint-collision',
          profileIds: ['p1', 'p2'],
          summary: 'Duplicate hostname detected across profiles.',
          remediation: 'Rotate identity.',
        },
      ],
    });

    await waitFor(() => {
      const badge = screen.getByTestId('guardrails-header-badge');
      expect(badge.textContent).toMatch(/Critical Guardrail Alert \(1 Critical\)/i);
      expect(badge.className).toContain('badge--err');
    });

    // Now stale audit #1 resolves with 0 findings (100%) — flush microtasks BEFORE asserting!
    await act(async () => {
      resolveSlow({
        auditedAt: new Date().toISOString(),
        totalProfiles: 2,
        passedChecks: 10,
        totalChecks: 10,
        scorePercent: 100,
        findings: [],
      });
      await slowP;
      await Promise.resolve();
    });

    expect(screen.getByTestId('guardrails-header-badge').textContent).toMatch(
      /Critical Guardrail Alert \(1 Critical\)/i,
    );
    expect(screen.getByText('Duplicate hostname detected across profiles.')).toBeTruthy();
  });

  it('manages multi-account metadata & quotas in AccountPoolView and runs balanced + priority-order Smart Dispatch while skipping unverified/saturated profiles', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxyState = await baseApi.importProxyContent({
      sourceName: 'Account Pool Proxies',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@us-sjc.isp.example.net:1080#US-Residential',
        'socks5://u:p@sg-relay.isp.example.net:1080#SG-Residential',
        'socks5://u:p@jp-tokyo.isp.example.net:1080#JP-Residential',
      ].join('\n'),
    });

    const alpha = await baseApi.createProfile({
      name: 'Account-Alpha-Max20x',
      group: 'Production',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const beta = await baseApi.createProfile({
      name: 'Account-Beta-Pro',
      group: 'Production',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[1]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [],
    });
    const gammaUnverified = await baseApi.createProfile({
      name: 'Account-Gamma-Unverified',
      group: 'Staging',
      tags: [],
      notes: '',
      accentColor: '#f59e0b',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[2]!.id,
      expectedCountryCode: 'JP',
      initialMounts: [],
    });

    // Verify egress only on alpha & beta; leave gammaUnverified strictly unverified
    await baseApi.verifyProfileEgress(alpha.id);
    await baseApi.verifyProfileEgress(beta.id);
    window.claudedeck = baseApi;

    render(<App />);

    // Open Accounts & Quota left-rail tab
    const accountsNavBtn = await screen.findByRole('button', { name: /账号池与调度/i });
    fireEvent.click(accountsNavBtn);

    const poolRegion = await screen.findByRole('region', { name: 'Claude Account Pool' });
    expect(within(poolRegion).getByText('Account-Alpha-Max20x')).toBeTruthy();
    expect(within(poolRegion).getByText('Account-Beta-Pro')).toBeTruthy();
    expect(within(poolRegion).getByText('Account-Gamma-Unverified')).toBeTruthy();

    // Edit Account-Alpha via native <dialog> modal
    const editButtons = within(poolRegion).getAllByRole('button', {
      name: /编辑额度\/账号 \(Edit Account\)/i,
    });
    fireEvent.click(editButtons[0]!);

    const editDialog = screen.getByRole('dialog', { name: /编辑额度与账号 · Account-Alpha-Max20x/i });

    // Validation check: invalid email triggers modal alert
    fireEvent.change(within(editDialog).getByLabelText(/Claude 账号邮箱/i), {
      target: { value: 'not-an-email' },
    });
    fireEvent.click(within(editDialog).getByRole('button', { name: /保存账号配置/i }));
    expect(within(editDialog).getByRole('alert').textContent).toMatch(/Invalid email/i);

    // Save valid Alpha account: high priority #10, higher 5h usage (65%)
    fireEvent.change(within(editDialog).getByLabelText(/Claude 账号邮箱/i), {
      target: { value: 'alpha@claudedeck.test' },
    });
    fireEvent.change(within(editDialog).getByLabelText(/订阅方案/i), {
      target: { value: 'Max 20x' },
    });
    fireEvent.change(within(editDialog).getByLabelText(/5h 滚动额度使用率/i), {
      target: { value: '65' },
    });
    fireEvent.change(within(editDialog).getByLabelText(/7d 周额度使用率/i), {
      target: { value: '40' },
    });
    fireEvent.change(within(editDialog).getByLabelText(/调度优先级/i), {
      target: { value: '10' },
    });
    fireEvent.click(within(editDialog).getByLabelText(/Desktop 已授权/i));
    fireEvent.click(within(editDialog).getByLabelText(/Code 已授权/i));
    fireEvent.click(within(editDialog).getByLabelText(/启用自动调度/i));
    fireEvent.click(within(editDialog).getByRole('button', { name: /保存账号配置/i }));

    await waitFor(() => {
      expect(within(poolRegion).getByText('alpha@claudedeck.test')).toBeTruthy();
      expect(within(poolRegion).getByText('Max 20x')).toBeTruthy();
      expect(within(poolRegion).getByText('Priority #10')).toBeTruthy();
      expect(within(poolRegion).getByText('Desktop ✓')).toBeTruthy();
      expect(within(poolRegion).getByText('Code ✓')).toBeTruthy();
    });

    // Edit Account-Beta: lower priority #50, much lower 5h usage (15%)
    fireEvent.click(
      within(poolRegion).getAllByRole('button', { name: /编辑额度\/账号 \(Edit Account\)/i })[1]!,
    );
    const betaDialog = screen.getByRole('dialog', { name: /编辑额度与账号 · Account-Beta-Pro/i });
    fireEvent.change(within(betaDialog).getByLabelText(/Claude 账号邮箱/i), {
      target: { value: 'beta@claudedeck.test' },
    });
    fireEvent.change(within(betaDialog).getByLabelText(/订阅方案/i), {
      target: { value: 'Pro' },
    });
    fireEvent.change(within(betaDialog).getByLabelText(/5h 滚动额度使用率/i), {
      target: { value: '15' },
    });
    fireEvent.change(within(betaDialog).getByLabelText(/7d 周额度使用率/i), {
      target: { value: '12' },
    });
    fireEvent.change(within(betaDialog).getByLabelText(/调度优先级/i), {
      target: { value: '50' },
    });
    fireEvent.click(within(betaDialog).getByLabelText(/Desktop 已授权/i));
    fireEvent.click(within(betaDialog).getByLabelText(/启用自动调度/i));
    fireEvent.click(within(betaDialog).getByRole('button', { name: /保存账号配置/i }));

    await waitFor(() => {
      expect(within(poolRegion).getByText('beta@claudedeck.test')).toBeTruthy();
      expect(within(poolRegion).getByText('Priority #50')).toBeTruthy();
    });

    // Enable autoDispatch directly on Gamma (still unverified egress!) via inline toggle
    fireEvent.click(screen.getByLabelText('Toggle auto-dispatch for Account-Gamma-Unverified'));
    await waitFor(() => {
      expect(screen.getByText('Auto-Dispatch: 3')).toBeTruthy();
    });

    // 1. Run Balanced strategy -> Beta (15% 5h) MUST beat Alpha (65% 5h), Gamma MUST be skipped as unverified!
    const dispatcher = screen.getByRole('region', { name: 'Smart Account Dispatcher' });
    fireEvent.click(
      within(dispatcher).getByRole('button', { name: /智能分配下一可用账号/i }),
    );

    const winnerBalanced = await within(dispatcher).findByTestId('dispatch-winner-card');
    expect(winnerBalanced.textContent).toContain('Account-Beta-Pro');

    const skippedTable = within(dispatcher).getByRole('region', {
      name: 'Skipped Ineligible Profiles',
    });
    expect(skippedTable.textContent).toContain('Account-Gamma-Unverified');
    expect(skippedTable.textContent).toMatch(/Unverified egress/i);

    // 2. Switch to Priority Order strategy -> Alpha (#10) MUST beat Beta (#50), Gamma STILL skipped!
    fireEvent.change(within(dispatcher).getByLabelText(/调度策略/i), {
      target: { value: 'priority-order' },
    });
    fireEvent.click(
      within(dispatcher).getByRole('button', { name: /智能分配下一可用账号/i }),
    );

    await waitFor(() => {
      const winnerPriority = within(dispatcher).getByTestId('dispatch-winner-card');
      expect(winnerPriority.textContent).toContain('Account-Alpha-Max20x');
    });

    // 3. Push Alpha 5h usage to 92% (>= 90% red threshold) -> Priority Order safely skips Alpha & selects Beta!
    await baseApi.updateClaudeAccountMeta!({
      profileId: alpha.id,
      fiveHourUsagePercent: 92,
    });
    // Ensure gamma stays unverified and reload via quick toggle or dispatch
    expect(gammaUnverified.geo.resolvedExitIp).toBeNull();
    fireEvent.click(
      within(dispatcher).getByRole('button', { name: /智能分配下一可用账号/i }),
    );

    await waitFor(() => {
      const winnerAfterCap = within(dispatcher).getByTestId('dispatch-winner-card');
      expect(winnerAfterCap.textContent).toContain('Account-Beta-Pro');
      const updatedSkipped = within(dispatcher).getByRole('region', {
        name: 'Skipped Ineligible Profiles',
      });
      expect(updatedSkipped.textContent).toContain('Account-Alpha-Max20x');
      expect(updatedSkipped.textContent).toMatch(/5h rolling quota/i);
    });

    // 4. Verify 1-click "进入工作台" button on winner card switches cleanly to Active Workbenches
    fireEvent.click(
      within(within(dispatcher).getByTestId('dispatch-winner-card')).getByRole('button', {
        name: /进入工作台/i,
      }),
    );
    expect(
      await screen.findByRole('navigation', { name: 'Workbench Views' }),
    ).toBeTruthy();
    expect(screen.getByTestId('sidebar-workbench-profile-card').textContent).toContain(
      'Account-Beta-Pro',
    );
  });

  it('decodes RFB 3.8 Raw + CopyRect frames onto canvas and forwards mouse/keyboard events in VncCanvasViewer', () => {
    const wsInstances: Array<{
      url: string;
      binaryType: string;
      readyState: number;
      send: ReturnType<typeof vi.fn>;
      close: ReturnType<typeof vi.fn>;
      onopen: (() => void) | null;
      onmessage: ((ev: { data: unknown }) => void) | null;
      onerror: (() => void) | null;
      onclose: ((ev: { code?: number }) => void) | null;
    }> = [];

    class MockBinaryWs {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSING = 2;
      static readonly CLOSED = 3;

      url: string;
      binaryType = 'blob';
      readyState = MockBinaryWs.CONNECTING;
      send = vi.fn();
      close = vi.fn(() => {
        this.readyState = MockBinaryWs.CLOSED;
      });
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: (() => void) | null = null;
      onclose: ((ev: { code?: number }) => void) | null = null;

      constructor(url: string) {
        this.url = url;
        wsInstances.push(this);
      }
    }

    const putImageDataMock = vi.fn();
    const drawImageMock = vi.fn();
    const createImageDataMock = vi.fn((width: number, height: number) => ({
      width,
      height,
      data: new Uint8ClampedArray(width * height * 4),
    }));

    const getContextSpy = vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(
      () =>
        ({
          putImageData: putImageDataMock,
          drawImage: drawImageMock,
          createImageData: createImageDataMock,
        }) as unknown as CanvasRenderingContext2D,
    );

    const originalWebSocket = globalThis.WebSocket;
    (globalThis as unknown as { WebSocket: unknown }).WebSocket = MockBinaryWs;

    try {
      render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5901"
          wsEndpoint="ws://127.0.0.1:41234/vnc"
          wsToken="auto-bridge-secret-token-xyz"
          hostname="LAT7440-RFB"
          profileName="RFB-Profile"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      // Auto-populated token MUST never echo in DOM text
      expect(document.body.textContent).not.toContain('auto-bridge-secret-token-xyz');

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      expect(wsInstances).toHaveLength(1);
      const ws = wsInstances[0]!;
      expect(ws.url).toBe('ws://127.0.0.1:41234/vnc?token=auto-bridge-secret-token-xyz');
      expect(ws.binaryType).toBe('arraybuffer');

      ws.readyState = MockBinaryWs.OPEN;
      act(() => {
        ws.onopen?.();
      });

      const emitBytes = (bytes: Uint8Array) => {
        const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
        act(() => {
          ws.onmessage?.({ data: ab });
        });
      };

      // RFB 3.8 handshake: Version -> SecurityTypes([1]) -> SecurityResult(0) -> ServerInit(640x480)
      emitBytes(new TextEncoder().encode('RFB 003.008\n'));
      emitBytes(new Uint8Array([1, 1]));
      emitBytes(new Uint8Array([0, 0, 0, 0]));

      const nameBytes = new TextEncoder().encode('Xvnc-Guest');
      const serverInit = new Uint8Array(24 + nameBytes.byteLength);
      const siView = new DataView(serverInit.buffer);
      siView.setUint16(0, 640, false);
      siView.setUint16(2, 480, false);
      serverInit[4] = 32;
      serverInit[5] = 24;
      serverInit[7] = 1;
      siView.setUint32(20, nameBytes.byteLength, false);
      serverInit.set(nameBytes, 24);
      emitBytes(serverInit);

      const canvas = screen.getByLabelText('Isolated desktop canvas for LAT7440-RFB') as HTMLCanvasElement;
      expect(canvas.width).toBe(640);
      expect(canvas.height).toBe(480);
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 640x480 · 0 rects',
      );

      // FramebufferUpdate with 1 Raw 2x1 rect + 1 CopyRect
      const fbu = new Uint8Array(4 + 12 + 8 + 16);
      const fbuView = new DataView(fbu.buffer);
      fbu[0] = 0; // FramebufferUpdate
      fbuView.setUint16(2, 2, false); // 2 rects
      // Rect 1: Raw (x=5, y=6, w=2, h=1)
      fbuView.setUint16(4, 5, false);
      fbuView.setUint16(6, 6, false);
      fbuView.setUint16(8, 2, false);
      fbuView.setUint16(10, 1, false);
      fbuView.setInt32(12, 0, false);
      fbu.set([10, 20, 30, 0, 40, 50, 60, 0], 16);
      // Rect 2: CopyRect (dst=20,30 w=10,12 src=5,6)
      fbuView.setUint16(24, 20, false);
      fbuView.setUint16(26, 30, false);
      fbuView.setUint16(28, 10, false);
      fbuView.setUint16(30, 12, false);
      fbuView.setInt32(32, 1, false);
      fbuView.setUint16(36, 5, false);
      fbuView.setUint16(38, 6, false);
      emitBytes(fbu);

      expect(putImageDataMock).toHaveBeenCalledTimes(1);
      expect(drawImageMock).toHaveBeenCalledWith(canvas, 5, 6, 10, 12, 20, 30, 10, 12);
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 640x480 · 2 rects',
      );

      // Forward pointer & keyboard events over binary WS
      ws.send.mockClear();
      fireEvent.mouseDown(canvas, { button: 0, buttons: 1, clientX: 100, clientY: 50 });
      fireEvent.mouseMove(canvas, { buttons: 1, clientX: 120, clientY: 60 });
      fireEvent.mouseUp(canvas, { button: 0, buttons: 0, clientX: 120, clientY: 60 });
      fireEvent.keyDown(canvas, { key: 'Enter' });
      fireEvent.keyUp(canvas, { key: 'Enter' });

      expect(ws.send).toHaveBeenCalledTimes(5);
      const ptrDown = ws.send.mock.calls[0]![0] as Uint8Array;
      expect(ptrDown.byteLength).toBe(6);
      expect(ptrDown[0]).toBe(5);
      expect(ptrDown[1]).toBe(1);

      const keyDown = ws.send.mock.calls[3]![0] as Uint8Array;
      expect(keyDown.byteLength).toBe(8);
      expect(keyDown[0]).toBe(4);
      expect(keyDown[1]).toBe(1);
      expect(new DataView(keyDown.buffer).getUint32(4, false)).toBe(0xff0d);
    } finally {
      getContextSpy.mockRestore();
      (globalThis as unknown as { WebSocket: unknown }).WebSocket = originalWebSocket;
    }
  });

  it('keeps auto-wired wsToken strictly out of DOM input, shows remote wss:// token notice, releases stuck mouse buttons, and serializes async Blob frames in FIFO order', async () => {
    const wsInstances: Array<{
      url: string;
      binaryType: string;
      readyState: number;
      send: ReturnType<typeof vi.fn>;
      close: ReturnType<typeof vi.fn>;
      onopen: (() => void) | null;
      onmessage: ((ev: { data: unknown }) => void) | null;
      onerror: (() => void) | null;
      onclose: ((ev: { code?: number }) => void) | null;
    }> = [];

    class MockBlobWs {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSING = 2;
      static readonly CLOSED = 3;

      url: string;
      binaryType = 'blob';
      readyState = MockBlobWs.CONNECTING;
      send = vi.fn();
      close = vi.fn(() => {
        this.readyState = MockBlobWs.CLOSED;
      });
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: (() => void) | null = null;
      onclose: ((ev: { code?: number }) => void) | null = null;

      constructor(url: string) {
        this.url = url;
        wsInstances.push(this);
      }
    }

    const originalWebSocket = globalThis.WebSocket;
    (globalThis as unknown as { WebSocket: unknown }).WebSocket = MockBlobWs;

    try {
      const secretToken = 'auto-256bit-ws-bridge-token-never-in-dom';
      render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5901"
          wsEndpoint="ws://127.0.0.1:41234/vnc"
          wsToken={secretToken}
          hostname="T14G4-HARDENED"
          profileName="Hardened-VNC"
          runtimeMode="local-container"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
        />,
      );

      // 1. Auto-wired wsToken must NEVER appear in the password <input> value or anywhere in the DOM
      const tokenInput = screen.getByLabelText(/Bearer Token/i) as HTMLInputElement;
      expect(tokenInput.value).toBe('');
      expect(tokenInput.getAttribute('value')).toBe('');
      expect(document.body.innerHTML).not.toContain(secretToken);
      expect(document.body.textContent).not.toContain(secretToken);

      // Connecting still attaches the in-memory auto-wired token to loopback ws:// URL
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      expect(wsInstances).toHaveLength(1);
      expect(wsInstances[0]!.url).toBe(`ws://127.0.0.1:41234/vnc?token=${secretToken}`);

      // Disconnect and test remote wss:// with manual override token -> notice shown & token omitted from URL
      fireEvent.click(screen.getByRole('button', { name: /断开 \(Disconnect\)/i }));
      const endpointInput = screen.getByLabelText(/RFB \/ WebSocket 端点/i) as HTMLInputElement;
      fireEvent.change(endpointInput, { target: { value: 'wss://remote-vps.example.net/vnc' } });
      fireEvent.change(tokenInput, { target: { value: 'remote-override-secret-xyz' } });

      const notice = screen.getByTestId('vnc-remote-token-notice');
      expect(notice.textContent).toMatch(/wss:\/\//i);
      expect(notice.textContent).not.toContain('remote-override-secret-xyz');

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      expect(wsInstances).toHaveLength(2);
      const ws = wsInstances[1]!;
      expect(ws.url).toBe('wss://remote-vps.example.net/vnc');

      ws.readyState = MockBlobWs.OPEN;
      act(() => {
        ws.onopen?.();
      });

      // 2. Async Blob frames resolving out of order MUST still feed RfbClient in strict FIFO order
      let resolveFirst!: (ab: ArrayBuffer) => void;
      let resolveSecond!: (ab: ArrayBuffer) => void;
      const firstBlob = new Blob([]);
      const secondBlob = new Blob([]);
      Object.defineProperty(firstBlob, 'arrayBuffer', {
        configurable: true,
        value: () => new Promise<ArrayBuffer>((resolve) => { resolveFirst = resolve; }),
      });
      Object.defineProperty(secondBlob, 'arrayBuffer', {
        configurable: true,
        value: () => new Promise<ArrayBuffer>((resolve) => { resolveSecond = resolve; }),
      });

      act(() => {
        ws.onmessage?.({ data: firstBlob });
        ws.onmessage?.({ data: secondBlob });
      });

      const part1 = new TextEncoder().encode('RFB 003.008\n');
      const nameBytes = new TextEncoder().encode('FIFO-Guest');
      const serverInit = new Uint8Array(24 + nameBytes.byteLength);
      const siView = new DataView(serverInit.buffer);
      siView.setUint16(0, 320, false);
      siView.setUint16(2, 240, false);
      serverInit[4] = 32;
      serverInit[5] = 24;
      serverInit[7] = 1;
      siView.setUint32(20, nameBytes.byteLength, false);
      serverInit.set(nameBytes, 24);
      const part2 = new Uint8Array(2 + 4 + serverInit.byteLength);
      part2.set([1, 1], 0); // SecurityTypes([None])
      part2.set([0, 0, 0, 0], 2); // SecurityResult OK
      part2.set(serverInit, 6);

      // Resolve SECOND blob BEFORE FIRST blob
      await act(async () => {
        resolveSecond(part2.buffer.slice(part2.byteOffset, part2.byteOffset + part2.byteLength));
        await Promise.resolve();
      });
      expect(screen.queryByTestId('vnc-rfb-telemetry')).toBeNull();

      await act(async () => {
        resolveFirst(part1.buffer.slice(part1.byteOffset, part1.byteOffset + part1.byteLength));
        await Promise.resolve();
      });

      await waitFor(() => {
        expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
          'RFB 3.8 · 320x240 · 0 rects',
        );
      });

      // 3. Stuck mouse button fix: mouseMove with buttons=0 clears pressed button; onBlur releases held buttons
      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-HARDENED',
      ) as HTMLCanvasElement;
      ws.send.mockClear();

      fireEvent.mouseDown(canvas, { button: 0, buttons: 1, clientX: 50, clientY: 40 });
      fireEvent.mouseMove(canvas, { buttons: 0, clientX: 60, clientY: 45 });
      fireEvent.mouseDown(canvas, { button: 0, buttons: 1, clientX: 70, clientY: 50 });
      fireEvent.blur(canvas);

      expect(ws.send).toHaveBeenCalledTimes(4);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[1]).toBe(1); // down
      expect((ws.send.mock.calls[1]![0] as Uint8Array)[1]).toBe(0); // move with buttons=0 unstuck!
      expect((ws.send.mock.calls[2]![0] as Uint8Array)[1]).toBe(1); // down again
      expect((ws.send.mock.calls[3]![0] as Uint8Array)[1]).toBe(0); // blur releases held button!
    } finally {
      (globalThis as unknown as { WebSocket: unknown }).WebSocket = originalWebSocket;
    }
  });

  it('rejects empty numeric inputs in AccountPoolView, clears stale dispatchDecision on profiles update, and enforces scheduler auth/status gates in mock-bridge', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxyState = await baseApi.importProxyContent({
      sourceName: 'Hardening Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
        'socks5://u:p@sg-relay.isp.example.net:1080#SG-Exit',
      ].join('\n'),
    });

    const authorizedProf = await baseApi.createProfile({
      name: 'Authorized-Account',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const unauthProf = await baseApi.createProfile({
      name: 'Unauthorized-Account',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[1]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [],
    });

    await baseApi.verifyProfileEgress(authorizedProf.id);
    await baseApi.verifyProfileEgress(unauthProf.id);
    await baseApi.updateClaudeAccountMeta!({
      profileId: authorizedProf.id,
      desktopAuthorized: true,
      autoDispatch: true,
      fiveHourUsagePercent: 25,
      sevenDayUsagePercent: 18,
      priority: 20,
    });
    await baseApi.updateClaudeAccountMeta!({
      profileId: unauthProf.id,
      desktopAuthorized: false,
      codeAuthorized: false,
      autoDispatch: true,
      fiveHourUsagePercent: 5,
      sevenDayUsagePercent: 5,
      priority: 1,
    });

    const loadedProfiles = await baseApi.listProfiles();
    const updateMetaSpy = vi.fn(baseApi.updateClaudeAccountMeta!);
    const spyApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      updateClaudeAccountMeta: updateMetaSpy,
    };

    const { rerender } = render(
      <AccountPoolView
        profiles={loadedProfiles}
        busyProfileIds={new Set()}
        api={spyApi}
        onProfilesChanged={vi.fn()}
        onOpenIsolatedWindow={vi.fn()}
        onOpenWorkbench={vi.fn()}
        onVerifyEgress={vi.fn()}
      />,
    );

    // 1. Empty string numeric inputs MUST be rejected (not coerced via Number('') === 0)
    const editBtns = screen.getAllByRole('button', { name: /编辑额度\/账号 \(Edit Account\)/i });
    fireEvent.click(editBtns[0]!);
    const editDialog = screen.getByRole('dialog', { name: /编辑额度与账号 · Authorized-Account/i });

    const fiveHourInput = within(editDialog).getByLabelText(/5h 滚动额度使用率/i);
    const sevenDayInput = within(editDialog).getByLabelText(/7d 周额度使用率/i);
    const priorityInput = within(editDialog).getByLabelText(/调度优先级/i);
    const sessionsInput = within(editDialog).getByLabelText(/当前活跃会话数/i);
    const saveBtn = within(editDialog).getByRole('button', { name: /保存账号配置/i });

    fireEvent.change(fiveHourInput, { target: { value: '' } });
    fireEvent.click(saveBtn);
    expect(within(editDialog).getByRole('alert').textContent).toMatch(/5h usage must be 0\.\.100/i);
    expect(updateMetaSpy).not.toHaveBeenCalled();

    fireEvent.change(fiveHourInput, { target: { value: '25' } });
    fireEvent.change(sevenDayInput, { target: { value: '   ' } });
    fireEvent.click(saveBtn);
    expect(within(editDialog).getByRole('alert').textContent).toMatch(/7d usage must be 0\.\.100/i);
    expect(updateMetaSpy).not.toHaveBeenCalled();

    fireEvent.change(sevenDayInput, { target: { value: '18' } });
    fireEvent.change(sessionsInput, { target: { value: '' } });
    fireEvent.click(saveBtn);
    expect(within(editDialog).getByRole('alert').textContent).toMatch(/Active sessions/i);
    expect(updateMetaSpy).not.toHaveBeenCalled();

    fireEvent.change(sessionsInput, { target: { value: '0' } });
    fireEvent.change(priorityInput, { target: { value: '' } });
    fireEvent.click(saveBtn);
    expect(within(editDialog).getByRole('alert').textContent).toMatch(/Priority must be integer/i);
    expect(updateMetaSpy).not.toHaveBeenCalled();

    fireEvent.click(within(editDialog).getByRole('button', { name: /取消 \(Cancel\)/i }));

    // 2. Dispatch enforces desktopAuthorized || codeAuthorized in mock-bridge
    const dispatcher = screen.getByRole('region', { name: 'Smart Account Dispatcher' });
    fireEvent.click(
      within(dispatcher).getByRole('button', { name: /智能分配下一可用账号/i }),
    );

    const winnerCard = await within(dispatcher).findByTestId('dispatch-winner-card');
    expect(winnerCard.textContent).toContain('Authorized-Account');
    const skipped = within(dispatcher).getByRole('region', { name: 'Skipped Ineligible Profiles' });
    expect(skipped.textContent).toContain('Unauthorized-Account');
    expect(skipped.textContent).toMatch(/Neither Claude Desktop nor Claude Code is authorized/i);

    // 3. Updating `profiles` (e.g. winner deleted) MUST immediately clear stale dispatchDecision
    const remainingProfiles = loadedProfiles.filter((p) => p.id !== authorizedProf.id);
    rerender(
      <AccountPoolView
        profiles={remainingProfiles}
        busyProfileIds={new Set()}
        api={spyApi}
        onProfilesChanged={vi.fn()}
        onOpenIsolatedWindow={vi.fn()}
        onOpenWorkbench={vi.fn()}
        onVerifyEgress={vi.fn()}
      />,
    );
    expect(screen.queryByTestId('dispatch-winner-card')).toBeNull();
    expect(screen.queryByRole('region', { name: 'Skipped Ineligible Profiles' })).toBeNull();
  });

  it('resets cross-profile telemetry & VNC token on workbench switch, scopes windowBusy per profile, and links ARIA tab controls', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxyState = await baseApi.importProxyContent({
      sourceName: 'Multi-Profile Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
        'socks5://u:p@sg-relay.isp.example.net:1080#SG-Exit',
      ].join('\n'),
    });
    const profA = await baseApi.createProfile({
      name: 'Workbench-Profile-A',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const profB = await baseApi.createProfile({
      name: 'Workbench-Profile-B',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[1]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [],
    });
    await baseApi.startProfileRuntime(profA.id);
    await baseApi.startProfileRuntime(profB.id);
    const runningProfiles = await baseApi.listProfiles();

    let resolveOpenA!: (val: Awaited<ReturnType<ClaudeDeckBridgeApi['openIsolatedWindow']>>) => void;
    const pendingOpenA = new Promise<
      Awaited<ReturnType<ClaudeDeckBridgeApi['openIsolatedWindow']>>
    >((resolve) => {
      resolveOpenA = resolve;
    });

    let resolveRuntimeB!: (
      val: Awaited<ReturnType<ClaudeDeckBridgeApi['getRuntimeStatus']>>,
    ) => void;
    const pendingRuntimeB = new Promise<
      Awaited<ReturnType<ClaudeDeckBridgeApi['getRuntimeStatus']>>
    >((resolve) => {
      resolveRuntimeB = resolve;
    });

    const onStateChanged = vi.fn();
    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      getRuntimeStatus: vi.fn(async (pid: string) => {
        if (pid === profA.id) {
          const rt = await baseApi.getRuntimeStatus(pid);
          return rt
            ? {
                ...rt,
                vncWsEndpoint: 'ws://127.0.0.1:45501/vnc',
                vncWsToken: 'secret-token-for-profile-a-only',
              }
            : null;
        }
        return pendingRuntimeB;
      }),
      openIsolatedWindow: vi.fn((input) => {
        if (input.profileId === profA.id) {
          return pendingOpenA;
        }
        return baseApi.openIsolatedWindow(input);
      }),
    };

    const { rerender } = render(
      <ActiveWorkbenchView
        profiles={runningProfiles}
        selectedProfileId={profA.id}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
        onStateChanged={onStateChanged}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText(/ws:\/\/127\.0\.0\.1:45501\/vnc/)).toBeTruthy();
    });

    // Verify all 4 keep-alive panes are simultaneously mounted in the DOM
    expect(screen.getByTestId('wb-pane-overview')).toBeTruthy();
    expect(screen.getByTestId('wb-pane-browser')).toBeTruthy();
    expect(screen.getByTestId('wb-pane-claude-desktop')).toBeTruthy();
    expect(screen.getByTestId('wb-pane-claude-code')).toBeTruthy();

    // Start opening isolated window on Profile A (stays pending)
    const openWindowBtnA = screen.getAllByRole('button', {
      name: /打开 Claude\.ai 独立隔离窗口/i,
    })[0] as HTMLButtonElement;
    fireEvent.click(openWindowBtnA);
    expect(openWindowBtnA.disabled).toBe(true);

    // Switch immediately to Profile B while Profile B's telemetry & Profile A's window open are still in flight
    rerender(
      <ActiveWorkbenchView
        profiles={runningProfiles}
        selectedProfileId={profB.id}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
        onStateChanged={onStateChanged}
      />,
    );

    // Profile A's VNC endpoint MUST be cleared immediately (zero cross-profile leakage!)
    expect(screen.queryByText(/ws:\/\/127\.0\.0\.1:45501\/vnc/)).toBeNull();
    // Profile B's isolated window controls MUST remain enabled even while Profile A is busy
    const openWindowBtnB = screen.getAllByRole('button', {
      name: /打开 Claude\.ai 独立隔离窗口/i,
    })[0] as HTMLButtonElement;
    expect(openWindowBtnB.disabled).toBe(false);

    // Resolve Profile A's open window & Profile B's runtime cleanly
    const winInfoA = await baseApi.openIsolatedWindow({
      profileId: profA.id,
      target: 'self-test',
    });
    const rtB = await baseApi.getRuntimeStatus(profB.id);
    await act(async () => {
      resolveOpenA(winInfoA);
      resolveRuntimeB(rtB);
      await pendingOpenA;
      await pendingRuntimeB;
      await Promise.resolve();
    });

    // Parent state refresh was triggered AND Profile A's window telemetry never leaked onto Profile B
    expect(onStateChanged).toHaveBeenCalled();
    expect(screen.queryByText(new RegExp(winInfoA.partition))).toBeNull();
  });

  it('blocks Esc/close dismissal in ModalDialog when disableClose is true and restores initial focus on re-open', () => {
    const onCloseSpy = vi.fn();
    const { rerender } = render(
      <ModalDialog open={true} disableClose={true} title="Saving Modal" onClose={onCloseSpy}>
        <input aria-label="First modal field" autoFocus data-autofocus="true" />
      </ModalDialog>,
    );

    const dialog = screen.getByRole('dialog', { name: 'Saving Modal' }) as HTMLDialogElement;
    const firstInput = screen.getByLabelText('First modal field') as HTMLInputElement;
    expect(document.activeElement).toBe(firstInput);
    expect(dialog.getAttribute('closedby')).toBe('none');

    const closeBtn = screen.getByRole('button', { name: /Close modal/i }) as HTMLButtonElement;
    expect(closeBtn.disabled).toBe(true);
    fireEvent.click(closeBtn);
    expect(onCloseSpy).not.toHaveBeenCalled();

    const cancelEv = new Event('cancel', { cancelable: true });
    act(() => {
      dialog.dispatchEvent(cancelEv);
    });
    expect(cancelEv.defaultPrevented).toBe(true);
    expect(onCloseSpy).not.toHaveBeenCalled();

    // Close modal cleanly, move focus elsewhere, then re-open -> initial focus must be restored
    rerender(
      <ModalDialog open={false} disableClose={false} title="Saving Modal" onClose={onCloseSpy}>
        <input aria-label="First modal field" autoFocus data-autofocus="true" />
      </ModalDialog>,
    );
    firstInput.blur();
    expect(document.activeElement).not.toBe(firstInput);

    rerender(
      <ModalDialog open={true} disableClose={false} title="Saving Modal" onClose={onCloseSpy}>
        <input aria-label="First modal field" autoFocus data-autofocus="true" />
      </ModalDialog>,
    );
    expect(document.activeElement).toBe(firstInput);
  });

  it('validates 64-hex SHA-256 in ProxyPoolView Mihomo installer, sets responsive data-label attributes, flags countryMismatch in SecurityGuardrailsView, and enforces mock-bridge DeckService parity', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const installSpy = vi.spyOn(baseApi, 'installMihomoBinary');
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Parity Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@sg-relay.isp.example.net:1080#SG-Node',
        'socks5://u:p@ca-toronto.isp.example.net:1080#CA-Node',
      ].join('\n'),
    });

    const onUpdated = vi.fn();
    const { unmount } = render(
      <ProxyPoolView proxiesState={proxies} api={baseApi} onProxiesUpdated={onUpdated} />,
    );

    // 1. Proxy table cells carry localized responsive stacked data-label attributes
    const tableRegion = screen.getByRole('region', { name: 'Proxy Pool Nodes' });
    const firstRowCells = tableRegion.querySelectorAll('tbody tr:first-child td');
    expect(firstRowCells[0]?.getAttribute('data-label')).toBe('协议');
    expect(firstRowCells[1]?.getAttribute('data-label')).toBe('服务器与端口');
    expect(firstRowCells[2]?.getAttribute('data-label')).toBe('传输与 TLS');
    expect(firstRowCells[3]?.getAttribute('data-label')).toBe('TCP 延迟');

    // 2. Mihomo installer rejects missing / invalid SHA-256 and accepts valid 64-hex digest
    const shaInput = await screen.findByLabelText(/SHA-256 校验摘要/i);
    const installBtn = screen.getByRole('button', { name: /校验并安装 Mihomo/i });

    fireEvent.click(installBtn);
    expect(screen.getByRole('alert').textContent).toMatch(/64 hex/i);
    expect(installSpy).not.toHaveBeenCalled();

    const validSha = 'a'.repeat(64);
    fireEvent.change(shaInput, { target: { value: validSha } });
    fireEvent.click(installBtn);

    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledWith({ expectedSha256: validSha });
      expect(screen.getByText('Mihomo 内核已安装')).toBeTruthy();
    });
    unmount();

    // 3. mock-bridge parity: auto-english-by-country (SG & CA), persist:claudedeck-p-<id>, self-test URL, hot-swap/clone/reset guards, v3 backup stripping, and dispatch lastVerifiedAt parity
    const sgProfile = await baseApi.createProfile({
      name: 'SG-Auto-Locale',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'auto-english-by-country',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [],
    });
    const caProfile = await baseApi.createProfile({
      name: 'CA-Auto-Locale',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'auto-english-by-country',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[1]!.id,
      expectedCountryCode: 'CA',
      initialMounts: [],
    });

    const sgEgress = await baseApi.verifyProfileEgress(sgProfile.id);
    expect(sgEgress.ok).toBe(true);
    expect(sgEgress.alignedLocale).toBe('en_SG.UTF-8');
    expect(sgEgress.alignedBrowserLang).toBe('en-SG');

    const caEgress = await baseApi.verifyProfileEgress(caProfile.id);
    expect(caEgress.ok).toBe(true);
    expect(caEgress.alignedLocale).toBe('en_CA.UTF-8');
    expect(caEgress.alignedBrowserLang).toBe('en-CA');

    // Open isolated window -> partition `persist:claudedeck-p-<id>` and `self-test` URL
    const selfTestWin = await baseApi.openIsolatedWindow({
      profileId: sgProfile.id,
      target: 'self-test',
    });
    expect(selfTestWin.partition).toBe(`persist:claudedeck-p-${sgProfile.id}`);
    expect(selfTestWin.currentUrl).toBe('self-test');

    // Open isolated window blocks proxy/locale/runtime hot-swap, cloneProfile, and resetProfileIdentity
    await expect(
      baseApi.updateProfile({ id: sgProfile.id, localeMode: 'en_US' }),
    ).rejects.toThrow(/open isolated window/i);
    await expect(baseApi.cloneProfile(sgProfile.id)).rejects.toThrow(/open isolated window/i);
    await expect(baseApi.resetProfileIdentity(sgProfile.id, 'quick')).rejects.toThrow(
      /open isolated window/i,
    );
    await baseApi.closeIsolatedWindow(sgProfile.id);

    // Export v3 backup -> delete proxy source -> import backup clears stale geo & dangling targetId
    const backup = await baseApi.exportProfilesBackup({
      profileIds: [sgProfile.id],
      passphrase: 'strong-backup-passphrase',
    });
    expect(JSON.parse(backup.payload).version).toBe(3);
    await baseApi.deleteProxySource(proxies.sources[0]!.id);
    const importedBack = await baseApi.importProfilesBackup({
      payload: backup.payload,
      passphrase: 'strong-backup-passphrase',
      regenerateFingerprints: true,
    });
    expect(importedBack[0]!.geo.resolvedExitIp).toBeNull();
    expect(importedBack[0]!.geo.resolvedTimezone).toBeNull();
    expect(importedBack[0]!.proxy.targetId).toBeNull();

    // 4. SecurityGuardrailsView counts countryMismatch as unverified & blocked
    const mismatchProfile = {
      ...sgProfile,
      proxy: { ...sgProfile.proxy, targetId: 'node-sg-1', expectedCountryCode: 'US' },
      geo: {
        ...sgProfile.geo,
        resolvedExitIp: '138.75.214.88',
        resolvedCountryCode: 'SG',
        resolvedTimezone: 'Asia/Singapore',
      },
      lastError: null,
      status: 'stopped' as const,
    };
    render(
      <SecurityGuardrailsView
        profiles={[mismatchProfile]}
        proxiesState={proxies}
      />,
    );
    expect(screen.getByText('Verified Profiles: 0 / 1')).toBeTruthy();
    expect(screen.getByTestId('guardrails-header-badge').className).toContain('badge--err');
    expect(screen.getByText(/Country Mismatch/i)).toBeTruthy();
  });

  it('guards Seed Demo against double-clicks and drops stale async responses in AccountPoolView dispatch & ProfileFormModal fingerprint preview', async () => {
    // 1. App.tsx handleSeedDemoSetup double-click guard
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    let resolveImport!: (val: Awaited<ReturnType<ClaudeDeckBridgeApi['importProxyContent']>>) => void;
    const pendingImport = new Promise<Awaited<ReturnType<ClaudeDeckBridgeApi['importProxyContent']>>>(
      (resolve) => {
        resolveImport = resolve;
      },
    );
    const importSpy = vi.fn(() => pendingImport);
    const createProfileSpy = vi.spyOn(baseApi, 'createProfile');
    window.claudedeck = {
      ...baseApi,
      importProxyContent: importSpy,
    };

    const { unmount } = render(<App />);
    const seedBtn = await screen.findByRole('button', {
      name: /一键创建演示代理与示例环境/i,
    });
    // Rapid double click while first seed is in flight
    fireEvent.click(seedBtn);
    fireEvent.click(seedBtn);

    const realImported = await baseApi.importProxyContent({
      sourceName: 'Demo Residential Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://acct01:pass01@us-sjc.isp-egress.example.net:1080#US-SJC-Exit',
    });
    await act(async () => {
      resolveImport(realImported);
      await pendingImport;
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });
    expect(importSpy).toHaveBeenCalledTimes(1);
    expect(createProfileSpy).toHaveBeenCalledTimes(1);
    unmount();

    // 2. ProfileFormModal previewFingerprint sequence guard ignores stale slow response
    const fpSlow = await baseApi.previewFingerprint();
    const fpFast = await baseApi.previewFingerprint();
    let fpCall = 0;
    let resolveSlowFp!: (fp: FingerprintIdentity) => void;
    const slowFpP = new Promise<FingerprintIdentity>((resolve) => {
      resolveSlowFp = resolve;
    });
    const fpSeqApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      previewFingerprint: vi.fn(() => {
        fpCall += 1;
        return fpCall === 1 ? slowFpP : Promise.resolve(fpFast);
      }),
    };
    const { unmount: unmountModal } = render(
      <ProfileFormModal
        open={true}
        editingProfile={null}
        proxyNodes={[]}
        proxyChains={[]}
        api={fpSeqApi}
        onClose={vi.fn()}
        onSaved={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: /重新随机指纹/i }));
    await waitFor(() => {
      expect(screen.getByText(new RegExp(fpFast.hostname))).toBeTruthy();
    });
    await act(async () => {
      resolveSlowFp(fpSlow);
      await slowFpP;
      await Promise.resolve();
    });
    expect(screen.getByText(new RegExp(fpFast.hostname))).toBeTruthy();
    expect(screen.queryByText(new RegExp(fpSlow.hostname))).toBeNull();
    unmountModal();

    // 3. AccountPoolView handleDispatchNext sequence guard ignores stale slow response on profile update
    let resolveSlowDispatch!: (d: AccountDispatchDecision) => void;
    const slowDispatchP = new Promise<AccountDispatchDecision>((resolve) => {
      resolveSlowDispatch = resolve;
    });
    const profilesNow = await baseApi.listProfiles();
    const dispatchSeqApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      dispatchNextClaudeAccount: vi.fn(() => slowDispatchP),
    };
    const { rerender: rerenderPool } = render(
      <AccountPoolView
        profiles={profilesNow}
        busyProfileIds={new Set()}
        api={dispatchSeqApi}
        onProfilesChanged={vi.fn()}
        onOpenIsolatedWindow={vi.fn()}
        onOpenWorkbench={vi.fn()}
        onVerifyEgress={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: /智能分配下一可用账号/i }));
    // Deleting the candidate profile while dispatch #1 is in flight drops the stale deleted winner
    rerenderPool(
      <AccountPoolView
        profiles={[]}
        busyProfileIds={new Set()}
        api={dispatchSeqApi}
        onProfilesChanged={vi.fn()}
        onOpenIsolatedWindow={vi.fn()}
        onOpenWorkbench={vi.fn()}
        onVerifyEgress={vi.fn()}
      />,
    );
    await act(async () => {
      resolveSlowDispatch({
        selectedProfileId: profilesNow[0]!.id,
        selectedProfileName: 'Stale-Dispatch-Winner',
        strategy: 'balanced',
        reason: 'stale',
        rankedCandidates: [],
        skippedProfiles: [],
        decidedAt: new Date().toISOString(),
      });
      await slowDispatchP;
      await Promise.resolve();
    });
    expect(screen.queryByTestId('dispatch-winner-card')).toBeNull();
  });

  it('focuses ProfilesView search on Cmd+K / Ctrl+K (ignoring inputs and open dialogs) and filters profiles by status pills', async () => {
    render(<App />);

    // Seed demo setup -> 1 unverified profile (Claude-US-Residential-01)
    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    // Clone twice to produce 3 profiles: one Running+Verified, one Verified (stopped), one Pending (unverified)
    fireEvent.click(screen.getByRole('button', { name: /克隆 \(Clone\)/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01 (Clone)')).toBeTruthy();
    });
    const cloneBtns = screen.getAllByRole('button', { name: /克隆 \(Clone\)/i });
    fireEvent.click(cloneBtns[0]!);
    await waitFor(() => {
      expect(screen.getByText('Total Profiles: 3')).toBeTruthy();
    });

    // Verify egress on 2nd profile (stays stopped & verified)
    const verifyBtns = screen.getAllByRole('button', { name: /测出口 \(Verify IP & TZ\)/i });
    fireEvent.click(verifyBtns[1]!);
    await waitFor(() => {
      expect(screen.getByText(/出口验证通过/i)).toBeTruthy();
    });

    // Launch 1st profile (becomes running & verified), then return to Profiles view
    const launchBtns = screen.getAllByRole('button', { name: /启动 \(Launch\)/i });
    fireEvent.click(launchBtns[0]!);
    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'Workbench Views' })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: /环境管理/i }));

    const searchInput = (await screen.findByLabelText('Search isolated profiles')) as HTMLInputElement;
    expect(document.activeElement).not.toBe(searchInput);

    // 1. Ctrl+K focuses search input
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(document.activeElement).toBe(searchInput);

    // Blur and test Cmd+K (metaKey)
    searchInput.blur();
    expect(document.activeElement).not.toBe(searchInput);
    fireEvent.keyDown(window, { key: 'K', metaKey: true });
    expect(document.activeElement).toBe(searchInput);

    // 2. Cmd+K MUST NOT hijack focus when an open <dialog> is visible or focus is inside another input
    searchInput.blur();
    fireEvent.click(screen.getByRole('button', { name: /\+ 新建隔离环境/i }));
    const createDialog = screen.getByRole('dialog', { name: /新建隔离环境/i });
    const nameInput = within(createDialog).getByLabelText(/环境名称/i) as HTMLInputElement;
    nameInput.focus();
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    expect(document.activeElement).not.toBe(searchInput);
    fireEvent.click(within(createDialog).getByRole('button', { name: /取消 \(Cancel\)/i }));

    // 3. Status filter pills: 全部 (3) / 运行中 (1) / 已验证 (2) / 待处理 (1)
    const statusGroup = screen.getByRole('group', { name: 'Filter by profile status' });
    const table = screen.getByRole('region', { name: 'Isolated Claude Profiles' });

    fireEvent.click(within(statusGroup).getByRole('button', { name: /运行中 \(1\)/ }));
    expect(within(table).getAllByRole('row')).toHaveLength(2); // header + 1 running row

    fireEvent.click(within(statusGroup).getByRole('button', { name: /已验证 \(2\)/ }));
    expect(within(table).getAllByRole('row')).toHaveLength(3); // header + 2 verified rows

    fireEvent.click(within(statusGroup).getByRole('button', { name: /待处理 \(1\)/ }));
    expect(within(table).getAllByRole('row')).toHaveLength(2); // header + 1 pending row

    fireEvent.click(within(statusGroup).getByRole('button', { name: /全部 \(3\)/ }));
    expect(within(table).getAllByRole('row')).toHaveLength(4); // header + 3 rows
  });

  it('copies redacted diagnostic JSON from ActiveWorkbenchView with zero raw hostPath and zero vncAuthToken leaks', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxyState = await baseApi.importProxyContent({
      sourceName: 'Diag Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Diag-Exit',
    });
    const rawHostPath = '/Users/alice/top-secret-client-workspace';
    const secretVncWsToken = 'secret-vnc-ws-token-abc987654';
    const secretVncAuthToken = 'secret-vnc-auth-token-xyz123456';
    const rawBundleDir = '/Users/alice/.claudedeck/bundles/secret-dir';

    const profile = await baseApi.createProfile({
      name: 'Diag-Export-Profile',
      group: 'Audit',
      tags: ['diag-check'],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxyState.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [{ hostPath: rawHostPath, guestAlias: 'client-app', readOnly: true }],
    });
    const runtime = await baseApi.startProfileRuntime(profile.id);
    const openWindow = await baseApi.openIsolatedWindow({
      profileId: profile.id,
      target: 'claude-web',
    });
    const profiles = (await baseApi.listProfiles()).map((item) =>
      item.id === profile.id
        ? {
            ...item,
            lastError:
              'Failed to read /Users/alice/Library/ApplicationSupport/claudedeck/.vault.key with Authorization: Bearer secret_tok_123',
          }
        : item,
    );
    const diagReport = await baseApi.getProfileDiagnostics(profile.id);

    // Attach sensitive fields onto runtime & window mocks to verify strict allowlist redaction
    const runtimeWithSecrets = {
      ...runtime,
      vncWsToken: secretVncWsToken,
      vncAuthToken: secretVncAuthToken,
      bundleDir: rawBundleDir,
    };
    const windowWithTokenUrl = {
      ...openWindow,
      currentUrl: 'https://claude.ai/oauth/callback?token=oauth-secret-leak-555',
    };

    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      getRuntimeStatus: vi.fn().mockResolvedValue(runtimeWithSecrets),
      getProfileDiagnostics: vi.fn().mockResolvedValue({
        ...diagReport,
        runtime: runtimeWithSecrets,
      }),
      listIsolatedWindows: vi.fn().mockResolvedValue([windowWithTokenUrl]),
    };

    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    stubNavigatorClipboard(writeTextMock);

    render(
      <ActiveWorkbenchView
        profiles={profiles}
        selectedProfileId={profile.id}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
      />,
    );

    // Wait for telemetry & isolated window info to load
    await waitFor(() => {
      expect(
        screen.getByRole('status', { name: 'Isolated Window Live Telemetry' }),
      ).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /复制脱敏诊断 JSON/i }));

    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalledTimes(1);
    });

    const feedback = screen.getByTestId('workbench-diag-copy-status');
    expect(feedback.getAttribute('aria-live')).toBe('polite');
    expect(feedback.textContent).toMatch(/已复制脱敏诊断 JSON/);

    const copiedText = writeTextMock.mock.calls[0]![0] as string;
    // Assert ZERO raw hostPath, bundleDir, vncWsToken, vncAuthToken, OAuth query token, host home path, .vault.key, or Bearer token leaked!
    expect(copiedText).not.toContain(rawHostPath);
    expect(copiedText).not.toContain('/Users/alice');
    expect(copiedText).not.toContain('.vault.key');
    expect(copiedText).not.toContain('secret_tok_123');
    expect(copiedText).not.toContain(rawBundleDir);
    expect(copiedText).not.toContain(secretVncWsToken);
    expect(copiedText).not.toContain(secretVncAuthToken);
    expect(copiedText).not.toContain('oauth-secret-leak-555');
    expect(copiedText).not.toContain('hostPath');
    expect(copiedText).not.toContain('vncWsToken');
    expect(copiedText).not.toContain('vncAuthToken');

    const parsed = JSON.parse(copiedText) as {
      profile: {
        id: string;
        name: string;
        runtimeMode: string;
        status: string;
        lastError: string | null;
      };
      proxyAndGeo: { resolvedTimezone: string; resolvedLocale: string; egressVerified: boolean };
      fingerprintSummary: { display: { screenWidth: number }; hardware: { smbiosVendor: string } };
      jailedMounts: Array<{ guestPath: string; guestAlias: string; readOnly: boolean }>;
      runtime: { status: string; runtimeMode: string } | null;
      isolatedWindow: { partition: string; currentUrlOrigin: string } | null;
    };
    expect(parsed.profile.lastError).toBe(
      'Failed to read [REDACTED_HOST_PATH] with Authorization: Bearer [REDACTED]',
    );

    // Also verify descending-length substring sorting & ancestor dataDir derivation from bundleDir
    expect(
      sanitizeDiagnosticText('Err at /srv/app/secret-sub and /srv/app', [
        '/srv/app',
        '/srv/app/secret-sub',
      ]),
    ).toBe('Err at [REDACTED] and [REDACTED]');
    expect(
      sanitizeDiagnosticText(
        'Win C:\\Users\\bob\\AppData\\Roaming\\claudedeck\\.vault.key and Linux /home/bob/.ssh/id_ed25519',
        [],
      ),
    ).toBe('Win [REDACTED_HOST_PATH] and Linux [REDACTED_HOST_PATH]');
    const ancestorSnapshot = buildRedactedDiagnosticSnapshot(
      {
        ...profiles[0]!,
        lastError:
          'Failed opening /opt/custom-deck-data/.vault.key and /Users/alice/Library/Application Support/claudedeck-data/.vault.key',
      },
      {
        ...runtimeWithSecrets,
        bundleDir: '/opt/custom-deck-data/runtimes/prof-123',
      },
      null,
      null,
    );
    expect(ancestorSnapshot.profile.lastError).not.toContain('/opt/custom-deck-data');
    expect(ancestorSnapshot.profile.lastError).not.toContain('/Users/alice');
    expect(ancestorSnapshot.profile.lastError).toContain('[REDACTED]/.vault.key');
    expect(ancestorSnapshot.profile.lastError).toContain('[REDACTED_HOST_PATH]');
    expect(parsed.profile.id).toBe(profile.id);
    expect(parsed.profile.name).toBe('Diag-Export-Profile');
    expect(parsed.profile.runtimeMode).toBe('local-container');
    expect(parsed.profile.status).toBe('running');
    expect(parsed.proxyAndGeo.resolvedLocale).toBe('en_US.UTF-8');
    expect(parsed.proxyAndGeo.egressVerified).toBe(true);
    expect(parsed.fingerprintSummary.display.screenWidth).toBeGreaterThan(0);
    expect(parsed.fingerprintSummary.hardware.smbiosVendor.length).toBeGreaterThan(0);
    expect(parsed.jailedMounts).toEqual([
      { guestPath: '/workspace/projects/client-app', guestAlias: 'client-app', readOnly: true },
    ]);
    expect(parsed.runtime?.status).toBe('running');
    expect(parsed.isolatedWindow?.partition).toContain('persist:claudedeck-');
    expect(parsed.isolatedWindow?.currentUrlOrigin).toBe('https://claude.ai');
  });

  it('refreshes HTTPS subscription sources in ProxyPoolView with per-source loading guard, aria-live summary, and warnings', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    await baseApi.importProxyContent({
      sourceName: 'Main HTTPS Sub',
      kind: 'subscription-url',
      contentOrUrl: 'https://sub.provider.example.com/api/v1/subscribe?token=abc',
    });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Static URI List',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Static',
    });

    const subSource = proxies.sources.find((s) => s.kind === 'subscription-url')!;
    expect(subSource).toBeTruthy();
    expect(subSource.secretRefId).toBeTruthy();

    let resolveRefresh!: (val: RefreshProxySourceResult) => void;
    const pendingRefresh = new Promise<RefreshProxySourceResult>((resolve) => {
      resolveRefresh = resolve;
    });
    const refreshSpy = vi.fn().mockReturnValue(pendingRefresh);
    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      refreshProxySource: refreshSpy,
    };

    const onUpdated = vi.fn();
    render(<ProxyPoolView proxiesState={proxies} api={customApi} onProxiesUpdated={onUpdated} />);

    // Only the subscription-url source (with secretRefId) gets a "刷新订阅" button
    const refreshButtons = screen.getAllByRole('button', { name: /刷新订阅/i });
    expect(refreshButtons).toHaveLength(1);
    const refreshBtn = refreshButtons[0] as HTMLButtonElement;
    expect(refreshBtn.textContent).toContain('Main HTTPS Sub');

    // Rapid double-click must only invoke refreshProxySource once
    fireEvent.click(refreshBtn);
    fireEvent.click(refreshBtn);
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(refreshSpy).toHaveBeenCalledWith(subSource.id);
    expect(refreshBtn.disabled).toBe(true);
    expect(refreshBtn.textContent).toContain('刷新中...');

    const refreshedSnapshot: ProxiesStateSnapshot = {
      ...proxies,
      sources: proxies.sources.map((s) =>
        s.id === subSource.id ? { ...s, nodeCount: s.nodeCount + 1 } : s,
      ),
    };
    await act(async () => {
      resolveRefresh({
        snapshot: refreshedSnapshot,
        sourceId: subSource.id,
        addedCount: 2,
        updatedCount: 3,
        removedCount: 1,
        warnings: ['Skipped 1 unsupported wireguard node'],
      });
      await pendingRefresh;
    });

    await waitFor(() => {
      expect(onUpdated).toHaveBeenCalledWith(refreshedSnapshot);
      const statusEl = screen.getByTestId('proxy-pool-status');
      expect(statusEl.getAttribute('aria-live')).toBe('polite');
      expect(statusEl.textContent).toContain('订阅已刷新');
      expect(statusEl.textContent).toContain('新增 2 / 更新 3 / 移除 1 个节点');
      expect(statusEl.textContent).toContain('Skipped 1 unsupported wireguard node');
    });
    expect(refreshBtn.disabled).toBe(false);
  });

  it('filters proxy nodes by search query and protocol pills, sorts by latency with null at bottom, and resets filtered empty state in ProxyPoolView', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const nowIso = new Date().toISOString();
    const proxies: ProxiesStateSnapshot = {
      sources: [
        {
          id: 'src_diverse',
          name: 'Diverse Pool',
          kind: 'yaml-import',
          nodeCount: 5,
          secretRefId: null,
          autoRefreshMinutes: 0,
          lastRefreshError: null,
          subscriptionQuota: null,
          updatedAt: nowIso,
        },
      ],
      nodes: [
        {
          id: 'n_vless_slow',
          name: 'DE-Frankfurt-VLESS',
          sourceId: 'src_diverse',
          protocol: 'vless',
          server: 'de-fra.edge.example.net',
          port: 443,
          tls: true,
          sni: 'cdn.example.net',
          skipCertVerify: false,
          transport: 'ws',
          outboundConfig: { type: 'vless' },
          secretRefId: 'sec_1',
          latencyMs: 120,
          lastError: null,
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'n_trojan_unprobed',
          name: 'JP-Tokyo-Trojan',
          sourceId: 'src_diverse',
          protocol: 'trojan',
          server: 'jp-tyo.isp.example.net',
          port: 2083,
          tls: true,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'trojan' },
          secretRefId: 'sec_2',
          latencyMs: null,
          lastError: null,
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'n_socks_fast',
          name: 'US-SJC-Residential',
          sourceId: 'src_diverse',
          protocol: 'socks5',
          server: 'us-sjc.isp.example.net',
          port: 1080,
          tls: false,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'socks5' },
          secretRefId: 'sec_3',
          latencyMs: 35,
          lastError: null,
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'n_hy2_mid',
          name: 'SG-Hysteria-Relay',
          sourceId: 'src_diverse',
          protocol: 'hysteria2',
          server: 'sg-sin.relay.example.net',
          port: 8443,
          tls: true,
          skipCertVerify: false,
          transport: 'udp',
          outboundConfig: { type: 'hysteria2' },
          secretRefId: 'sec_4',
          latencyMs: 70,
          lastError: null,
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'n_vless_timeout',
          name: 'UK-London-VLESS',
          sourceId: 'src_diverse',
          protocol: 'vless',
          server: 'uk-lon.edge.example.net',
          port: 443,
          tls: true,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'vless' },
          secretRefId: 'sec_5',
          latencyMs: null,
          lastError: 'ETIMEDOUT',
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
      ],
      chains: [],
      mihomoRunning: true,
      mihomoBinaryPath: '/usr/local/bin/mihomo',
    };

    render(<ProxyPoolView proxiesState={proxies} api={baseApi} onProxiesUpdated={vi.fn()} />);

    const tableRegion = screen.getByRole('region', { name: 'Proxy Pool Nodes' });
    const getBodyRowNames = () =>
      Array.from(tableRegion.querySelectorAll('tbody tr th[scope="row"]')).map(
        (th) => th.textContent?.trim() ?? '',
      );

    expect(getBodyRowNames()).toEqual([
      'DE-Frankfurt-VLESS',
      'JP-Tokyo-Trojan',
      'US-SJC-Residential',
      'SG-Hysteria-Relay',
      'UK-London-VLESS',
    ]);

    // Protocol filter pills reflect exact pool contents & counts
    const protoGroup = screen.getByRole('group', { name: /按协议筛选代理节点/i });
    expect(within(protoGroup).getByRole('button', { name: '全部 (5)' }).getAttribute('aria-pressed')).toBe('true');
    expect(within(protoGroup).getByRole('button', { name: 'VLESS (2)' })).toBeTruthy();
    expect(within(protoGroup).getByRole('button', { name: 'Trojan (1)' })).toBeTruthy();
    expect(within(protoGroup).getByRole('button', { name: 'Hysteria2 (1)' })).toBeTruthy();
    expect(within(protoGroup).getByRole('button', { name: 'SOCKS5 (1)' })).toBeTruthy();
    expect(within(protoGroup).queryByRole('button', { name: /VMess/i })).toBeNull();
    expect(within(protoGroup).queryByRole('button', { name: /SSH/i })).toBeNull();

    // Search by server, port, protocol, and name; then clear with clear button
    const searchInput = screen.getByLabelText(/搜索代理节点/i) as HTMLInputElement;
    fireEvent.change(searchInput, { target: { value: '8443' } });
    expect(getBodyRowNames()).toEqual(['SG-Hysteria-Relay']);

    fireEvent.change(searchInput, { target: { value: 'us-sjc.isp' } });
    expect(getBodyRowNames()).toEqual(['US-SJC-Residential']);

    fireEvent.change(searchInput, { target: { value: 'trojan' } });
    expect(getBodyRowNames()).toEqual(['JP-Tokyo-Trojan']);

    fireEvent.click(screen.getByRole('button', { name: /清除搜索/i }));
    expect(searchInput.value).toBe('');
    expect(getBodyRowNames()).toHaveLength(5);

    // Filter by protocol pill (VLESS -> 2 rows)
    const vlessPill = within(protoGroup).getByRole('button', { name: 'VLESS (2)' });
    fireEvent.click(vlessPill);
    expect(vlessPill.getAttribute('aria-pressed')).toBe('true');
    expect(getBodyRowNames()).toEqual(['DE-Frankfurt-VLESS', 'UK-London-VLESS']);

    fireEvent.click(within(protoGroup).getByRole('button', { name: '全部 (5)' }));
    expect(getBodyRowNames()).toHaveLength(5);

    // Toggle "按延迟排序": lowest latencyMs first, null latency nodes at bottom
    const sortBtn = screen.getByRole('button', { name: /按延迟排序/i });
    expect(sortBtn.getAttribute('aria-pressed')).toBe('false');
    fireEvent.click(sortBtn);
    expect(sortBtn.getAttribute('aria-pressed')).toBe('true');
    const latencyHeader = within(tableRegion).getByRole('columnheader', {
      name: /TCP 延迟/i,
    });
    expect(latencyHeader.getAttribute('aria-sort')).toBe('ascending');
    expect(getBodyRowNames()).toEqual([
      'US-SJC-Residential', // 35 ms
      'SG-Hysteria-Relay', // 70 ms
      'DE-Frankfurt-VLESS', // 120 ms
      'JP-Tokyo-Trojan', // null (Unprobed)
      'UK-London-VLESS', // null (Timeout)
    ]);

    // Toggle off restores default order and removes aria-sort
    fireEvent.click(sortBtn);
    expect(sortBtn.getAttribute('aria-pressed')).toBe('false');
    expect(latencyHeader.getAttribute('aria-sort')).toBeNull();
    expect(getBodyRowNames()[0]).toBe('DE-Frankfurt-VLESS');

    // Filtered empty state ("没有匹配的代理节点" + "重置筛选")
    fireEvent.change(searchInput, { target: { value: 'no-such-proxy-node-999' } });
    expect(screen.getByText(/没有匹配的代理节点/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '重置筛选' }));
    expect(searchInput.value).toBe('');
    expect(getBodyRowNames()).toHaveLength(5);
  });

  it('runs one-click batch egress verification from ProfilesView, SecurityGuardrailsView, and App without double-submitting', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Batch Verify Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Batch-Exit',
    });
    const nodeId = proxies.nodes[0]!.id;

    const validProf = await baseApi.createProfile({
      name: 'Batch-Valid-US',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const mismatchProf = await baseApi.createProfile({
      name: 'Batch-Mismatch-GB',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#f59e0b',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeId,
      expectedCountryCode: 'GB',
      initialMounts: [],
    });
    const unboundProf = await baseApi.createProfile({
      name: 'Batch-Unbound',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#f43f5e',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });
    const initialProfiles = await baseApi.listProfiles();
    const mockBatchResult: VerifyAllProfilesEgressResult = {
      checkedAt: new Date().toISOString(),
      total: 3,
      verifiedCount: 1,
      failedCount: 1,
      skippedCount: 1,
      results: [
        {
          profileId: validProf.id,
          profileName: validProf.name,
          status: 'verified',
          egress: null,
        },
        {
          profileId: mismatchProf.id,
          profileName: mismatchProf.name,
          status: 'failed',
          egress: null,
          reason: 'Country mismatch',
        },
        {
          profileId: unboundProf.id,
          profileName: unboundProf.name,
          status: 'skipped',
          egress: null,
          reason: 'No proxy node or chain bound to profile.',
        },
      ],
    };

    // 1. Standalone ProfilesView: in-flight guard prevents double-submit & shows aria-live="polite" banner + calls onRefresh
    let resolveProfilesBatch!: (val: VerifyAllProfilesEgressResult) => void;
    const profilesBatchPromise = new Promise<VerifyAllProfilesEgressResult>((resolve) => {
      resolveProfilesBatch = resolve;
    });
    const profilesVerifySpy = vi.fn().mockReturnValue(profilesBatchPromise);
    const profilesRefreshSpy = vi.fn().mockResolvedValue(undefined);
    const profilesApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      verifyAllProfilesEgress: profilesVerifySpy,
    };

    const { unmount: unmountProfiles } = render(
      <ProfilesView
        profiles={initialProfiles}
        proxyNodes={proxies.nodes}
        proxyChains={proxies.chains}
        busyProfileIds={new Set()}
        api={profilesApi}
        onOpenCreateModal={vi.fn()}
        onOpenEditModal={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
        onOpenWorkbench={vi.fn()}
        onVerifyEgress={vi.fn()}
        onCloneProfile={vi.fn()}
        onResetIdentity={vi.fn()}
        onDeleteProfile={vi.fn()}
        onSeedDemoSetup={vi.fn()}
        onBatchVerifyEgress={vi.fn()}
        onBatchLaunchProfiles={vi.fn()}
        onBatchStopProfiles={vi.fn()}
        onTileTwoProfiles={vi.fn()}
        onOpenIsolatedWindow={vi.fn()}
        onProfilesImported={vi.fn()}
        onRefresh={profilesRefreshSpy}
      />,
    );

    const profilesBtn = screen.getByRole('button', { name: /批量验证出口/i }) as HTMLButtonElement;
    fireEvent.click(profilesBtn);
    fireEvent.click(profilesBtn);
    expect(profilesVerifySpy).toHaveBeenCalledTimes(1);
    expect(profilesBtn.disabled).toBe(true);
    expect(profilesBtn.textContent).toContain('批量验证中...');
    // While batch egress verification is active, per-profile mutation/launch/verify buttons must be disabled
    const guardedRowButtons = screen.getAllByRole('button', {
      name: /启动 \(Launch\)|测出口 \(Verify IP & TZ\)|独立窗口 \(Isolated Window\)|自检页 \(Self-Test\)/i,
    });
    expect(guardedRowButtons.length).toBeGreaterThanOrEqual(4);
    for (const rowBtn of guardedRowButtons) {
      expect((rowBtn as HTMLButtonElement).disabled).toBe(true);
    }

    await act(async () => {
      resolveProfilesBatch(mockBatchResult);
      await profilesBatchPromise;
    });

    await waitFor(() => {
      expect(profilesRefreshSpy).toHaveBeenCalledTimes(1);
      const status = screen.getByTestId('profiles-batch-egress-status');
      expect(status.getAttribute('aria-live')).toBe('polite');
      expect(status.textContent).toContain('批量出口验证完成：通过 1 / 失败 1 / 跳过 1');
    });
    expect(profilesBtn.disabled).toBe(false);
    for (const launchBtn of screen.getAllByRole('button', { name: /启动 \(Launch\)/i })) {
      expect((launchBtn as HTMLButtonElement).disabled).toBe(false);
    }
    unmountProfiles();

    // 2. Standalone SecurityGuardrailsView: in-flight guard + aria-live="polite" banner + reloads profile & fleet audit
    let resolveGuardBatch!: (val: VerifyAllProfilesEgressResult) => void;
    const guardBatchPromise = new Promise<VerifyAllProfilesEgressResult>((resolve) => {
      resolveGuardBatch = resolve;
    });
    const guardVerifySpy = vi.fn().mockReturnValue(guardBatchPromise);
    const guardAuditSpy = vi.spyOn(baseApi, 'runFleetIsolationAudit');
    const guardRefreshSpy = vi.fn().mockResolvedValue(undefined);
    const guardApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      verifyAllProfilesEgress: guardVerifySpy,
    };

    const { unmount: unmountGuard } = render(
      <SecurityGuardrailsView
        profiles={initialProfiles}
        proxiesState={proxies}
        api={guardApi}
        onRefresh={guardRefreshSpy}
      />,
    );

    await waitFor(() => {
      expect(guardAuditSpy).toHaveBeenCalledTimes(1);
    });

    const guardBtn = screen.getByRole('button', { name: /批量验证出口/i }) as HTMLButtonElement;
    fireEvent.click(guardBtn);
    fireEvent.click(guardBtn);
    expect(guardVerifySpy).toHaveBeenCalledTimes(1);
    expect(guardBtn.disabled).toBe(true);

    await act(async () => {
      resolveGuardBatch(mockBatchResult);
      await guardBatchPromise;
    });

    await waitFor(() => {
      expect(guardRefreshSpy).toHaveBeenCalledTimes(1);
      expect(guardAuditSpy.mock.calls.length).toBeGreaterThanOrEqual(2);
      const status = screen.getByTestId('guardrails-batch-egress-status');
      expect(status.getAttribute('aria-live')).toBe('polite');
      expect(status.textContent).toContain('批量出口验证完成：通过 1 / 失败 1 / 跳过 1');
    });
    expect(guardBtn.disabled).toBe(false);
    unmountGuard();

    // 3. Full <App /> integration: shared handler updates ProfilesView & SecurityGuardrailsView + reloads state
    const appVerifySpy = vi.spyOn(baseApi, 'verifyAllProfilesEgress');
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText('Batch-Valid-US')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /批量验证出口/i }));
    await waitFor(() => {
      expect(appVerifySpy).toHaveBeenCalledTimes(1);
      const appBanner = screen.getByTestId('app-notice-banner');
      expect(appBanner.getAttribute('aria-live')).toBe('polite');
      expect(appBanner.textContent).toContain('批量出口验证完成：通过 1 / 失败 1 / 跳过 1');
    });
    // Profile row reflects refreshed egress IP & aligned IANA timezone
    expect(screen.getByText(/America\/Los_Angeles/)).toBeTruthy();

    // Navigate to Security Guardrails and trigger shared batch verify there too
    fireEvent.click(screen.getByRole('button', { name: /安全基线说明/i }));
    const guardrailsActionBtn = await screen.findByRole('button', { name: /批量验证出口/i });
    fireEvent.click(guardrailsActionBtn);
    await waitFor(() => {
      expect(appVerifySpy).toHaveBeenCalledTimes(2);
      expect(screen.getByTestId('app-notice-banner').textContent).toContain(
        '批量出口验证完成：通过 1 / 失败 1 / 跳过 1',
      );
    });
  });

  it('enforces mock-bridge parity for refreshProxySource and verifyAllProfilesEgress', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });

    // Import one subscription-url source and one non-subscription uri-list source
    const afterSub = await api.importProxyContent({
      sourceName: 'Parity HTTPS Sub',
      kind: 'subscription-url',
      contentOrUrl: 'https://sub.parity.example.com/clash.yaml',
    });
    const afterUri = await api.importProxyContent({
      sourceName: 'Parity Manual URI',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Parity-Exit',
    });

    const subSource = afterSub.sources[0]!;
    const uriSource = afterUri.sources.find((s) => s.kind === 'uri-list')!;
    const originalUpdatedAt = subSource.updatedAt;

    // 1. Non-subscription and unknown sources must be rejected
    await expect(api.refreshProxySource(uriSource.id)).rejects.toThrow(/not an HTTPS subscription/i);
    await expect(api.refreshProxySource('src_nonexistent')).rejects.toThrow(/not found/i);

    // 2. First subscription refresh adds a synced node, updates existing nodes, and advances updatedAt
    const refresh1 = await api.refreshProxySource(subSource.id);
    expect(refresh1.sourceId).toBe(subSource.id);
    expect(refresh1.addedCount).toBe(1);
    expect(refresh1.updatedCount).toBe(2);
    expect(refresh1.removedCount).toBe(0);
    expect(refresh1.warnings).toEqual([]);
    const refreshedSrc1 = refresh1.snapshot.sources.find((s) => s.id === subSource.id)!;
    expect(refreshedSrc1.nodeCount).toBe(3);
    expect(Date.parse(refreshedSrc1.updatedAt)).toBeGreaterThan(Date.parse(originalUpdatedAt));

    // 3. Second refresh rotates the previous unbound synced node (removedCount === 1)
    const refresh2 = await api.refreshProxySource(subSource.id);
    expect(refresh2.addedCount).toBe(1);
    expect(refresh2.updatedCount).toBe(2);
    expect(refresh2.removedCount).toBe(1);

    // Bind a profile to the newly synced node -> third refresh preserves it and emits a warning
    const latestSyncedNode = refresh2.snapshot.nodes.find((n) => n.name.includes('#2'))!;
    expect(latestSyncedNode).toBeTruthy();

    const pValid = await api.createProfile({
      name: 'Parity-Valid',
      group: 'Parity',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: latestSyncedNode.id,
      expectedCountryCode: 'GB',
      initialMounts: [],
    });

    const refresh3 = await api.refreshProxySource(subSource.id);
    expect(refresh3.removedCount).toBe(0);
    expect(refresh3.warnings.length).toBe(1);
    expect(refresh3.snapshot.nodes.some((n) => n.id === latestSyncedNode.id)).toBe(true);

    // 4. verifyAllProfilesEgress handles verified, failed (country mismatch), and skipped (unbound)
    const usNode = afterUri.nodes.find((n) => n.name === 'US-Parity-Exit')!;
    const pMismatch = await api.createProfile({
      name: 'Parity-Mismatch',
      group: 'Parity',
      tags: [],
      notes: '',
      accentColor: '#f59e0b',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: usNode.id,
      expectedCountryCode: 'JP',
      initialMounts: [],
    });
    const pUnbound = await api.createProfile({
      name: 'Parity-Unbound',
      group: 'Parity',
      tags: [],
      notes: '',
      accentColor: '#f43f5e',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });

    const batchAll = await api.verifyAllProfilesEgress();
    expect(batchAll.total).toBe(3);
    expect(batchAll.verifiedCount).toBe(1);
    expect(batchAll.failedCount).toBe(1);
    expect(batchAll.skippedCount).toBe(1);
    expect(batchAll.results.find((r) => r.profileId === pValid.id)?.status).toBe('verified');
    expect(batchAll.results.find((r) => r.profileId === pMismatch.id)?.status).toBe('failed');
    expect(batchAll.results.find((r) => r.profileId === pUnbound.id)?.status).toBe('skipped');

    // Verified profile geo state is updated in store
    const updatedProfiles = await api.listProfiles();
    const updatedValid = updatedProfiles.find((p) => p.id === pValid.id)!;
    expect(updatedValid.geo.resolvedCountryCode).toBe('GB');
    expect(updatedValid.geo.resolvedTimezone).toBe('Europe/London');

    // Subset profileIds filter
    const batchSubset = await api.verifyAllProfilesEgress({
      profileIds: [pValid.id, pUnbound.id],
    });
    expect(batchSubset.total).toBe(2);
    expect(batchSubset.verifiedCount).toBe(1);
    expect(batchSubset.failedCount).toBe(0);
    expect(batchSubset.skippedCount).toBe(1);
  });

  it('switches Apple appearance mode (浅色 / 自动 / 深色) via <meta name="color-scheme"> and localStorage, syncs across windows, and renders zero double "+ +" on Create Profile buttons', () => {
    const getVisibleText = (el: HTMLElement): string => {
      const clone = el.cloneNode(true) as HTMLElement;
      for (const hidden of clone.querySelectorAll('.sr-only, [aria-hidden="true"]')) {
        hidden.remove();
      }
      return (clone.textContent ?? '').replace(/\s+/g, ' ').trim();
    };

    const { unmount } = render(<App />);

    // 1. Default state follows OS preference ('system' -> 'light dark') with no localStorage override
    const switcher = screen.getByRole('group', { name: '外观模式' });
    const lightBtn = within(switcher).getByRole('button', { name: '浅色' });
    const autoBtn = within(switcher).getByRole('button', { name: '自动' });
    const darkBtn = within(switcher).getByRole('button', { name: '深色' });

    expect(autoBtn.getAttribute('aria-pressed')).toBe('true');
    expect(lightBtn.getAttribute('aria-pressed')).toBe('false');
    expect(darkBtn.getAttribute('aria-pressed')).toBe('false');
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('light dark');
    expect(window.localStorage.getItem('claudedeck:color-scheme')).toBeNull();

    // 2. Switching to Light persists 'light' and pins <meta name="color-scheme"> to 'light'
    fireEvent.click(lightBtn);
    expect(lightBtn.getAttribute('aria-pressed')).toBe('true');
    expect(autoBtn.getAttribute('aria-pressed')).toBe('false');
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('light');
    expect(window.localStorage.getItem('claudedeck:color-scheme')).toBe('light');

    // 3. Switching to Dark persists 'dark' and pins <meta name="color-scheme"> to 'dark'
    fireEvent.click(darkBtn);
    expect(darkBtn.getAttribute('aria-pressed')).toBe('true');
    expect(lightBtn.getAttribute('aria-pressed')).toBe('false');
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('dark');
    expect(window.localStorage.getItem('claudedeck:color-scheme')).toBe('dark');

    // 4. Returning to Auto clears localStorage override and restores 'light dark' per Modern Web Guidance
    fireEvent.click(autoBtn);
    expect(autoBtn.getAttribute('aria-pressed')).toBe('true');
    expect(darkBtn.getAttribute('aria-pressed')).toBe('false');
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('light dark');
    expect(window.localStorage.getItem('claudedeck:color-scheme')).toBeNull();

    // 5. Cross-window storage event keeps switcher and <meta name="color-scheme"> synchronized
    act(() => {
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: 'claudedeck:color-scheme',
          newValue: 'dark',
        }),
      );
    });
    expect(darkBtn.getAttribute('aria-pressed')).toBe('true');
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('dark');

    act(() => {
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: 'claudedeck:color-scheme',
          newValue: null,
        }),
      );
    });
    expect(autoBtn.getAttribute('aria-pressed')).toBe('true');
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('light dark');

    // 6. Both header & empty-state Create Profile buttons render zero visible "+" (no double "+ +" beside <Plus> icon)
    const createButtons = screen.getAllByRole('button', { name: /\+ 新建隔离环境/i });
    expect(createButtons).toHaveLength(2);
    for (const btn of createButtons) {
      expect(getVisibleText(btn)).toBe('新建隔离环境');
      expect(getVisibleText(btn)).not.toContain('+');
    }

    // 7. Re-mounting hydrates persisted preference from localStorage
    unmount();
    window.localStorage.setItem('claudedeck:color-scheme', 'light');
    render(<App />);
    const hydratedSwitcher = screen.getByRole('group', { name: '外观模式' });
    expect(
      within(hydratedSwitcher).getByRole('button', { name: '浅色' }).getAttribute('aria-pressed'),
    ).toBe('true');
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('light');

    // 8. Restricted localStorage errors still update <meta name="color-scheme"> cleanly
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('Blocked', 'SecurityError');
    });
    fireEvent.click(within(hydratedSwitcher).getByRole('button', { name: '深色' }));
    expect(
      document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')?.content,
    ).toBe('dark');
  });

  it('auto-recognizes Webshare proxy lists & .txt uploads in minimalist ProxyPoolView, masks passwords, switches default protocol live, and collapses advanced panels by default', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const importSpy = vi.spyOn(baseApi, 'importProxyContent');
    window.claudedeck = baseApi;

    render(<App />);

    // Navigate to Proxy Pool view
    fireEvent.click(screen.getByRole('button', { name: /代理与链路/i }));
    const nodesRegion = await screen.findByRole('region', { name: 'Proxy Pool Nodes' });
    expect(nodesRegion).toBeTruthy();

    // Verify 4-box Engine Status Banner is removed and all 3 advanced <details> panels start collapsed
    expect(screen.queryByText('Fail-Closed Routing Policy')).toBeNull();
    const detailsElements = Array.from(document.querySelectorAll('details.deck-disclosure'));
    expect(detailsElements).toHaveLength(3);
    for (const detailsEl of detailsElements) {
      expect((detailsEl as HTMLDetailsElement).open).toBe(false);
    }

    // 1. Paste 5 Webshare-format lines (including IPv6 & {remark}) + 1 duplicate + 1 invalid line
    const pasteInput = screen.getByLabelText('批量粘贴代理 IP') as HTMLTextAreaElement;
    const websharePayload = [
      '198.51.100.10:6224:u1:SecretPass1',
      '198.51.100.11:6225:u2:SecretPass2{US-Node-2}',
      '198.51.100.12:6226:u3:SecretPass3',
      '203.0.113.20:8080:u4:SecretPass4',
      '[2001:db8::1]:1080:u5:SecretPass5',
      '198.51.100.10:6224:u1:SecretPass1',
      'not-a-valid-proxy-line',
    ].join('\n');

    fireEvent.change(pasteInput, { target: { value: websharePayload } });

    // Live recognition counts
    expect(screen.getByText('已识别 5 条')).toBeTruthy();
    expect(screen.getByText('重复 1 条')).toBeTruthy();
    expect(screen.getByText('无效 1 条')).toBeTruthy();

    // Live preview table masks all passwords as •••••• and NEVER echoes plaintext passwords
    const previewRegion = screen.getByRole('region', { name: '自动识别代理预览' });
    expect(previewRegion.querySelectorAll('tbody tr')).toHaveLength(7);
    expect(within(previewRegion).getAllByText('••••••')).toHaveLength(6); // 5 valid + 1 duplicate
    expect(within(previewRegion).getAllByText('SOCKS5')).toHaveLength(6);
    expect(within(previewRegion).getByText('US-Node-2')).toBeTruthy();
    expect(within(previewRegion).getAllByText('有效')).toHaveLength(5);
    expect(within(previewRegion).getAllByText('重复')).toHaveLength(1);
    expect(within(previewRegion).getAllByText('无效')).toHaveLength(1);

    const getDomTextExcludingTextarea = (): string => {
      const clone = document.body.cloneNode(true) as HTMLElement;
      for (const ta of clone.querySelectorAll('textarea')) {
        ta.remove();
      }
      return clone.textContent ?? '';
    };

    for (const secret of ['SecretPass1', 'SecretPass2', 'SecretPass3', 'SecretPass4', 'SecretPass5']) {
      expect(previewRegion.textContent).not.toContain(secret);
      expect(previewRegion.innerHTML).not.toContain(secret);
      expect(getDomTextExcludingTextarea()).not.toContain(secret);
    }

    // 2. Switching 默认协议 from SOCKS5 -> HTTPS updates live preview protocol immediately
    const defaultProtoSelect = screen.getByLabelText('默认代理协议') as HTMLSelectElement;
    expect(defaultProtoSelect.value).toBe('socks5');
    fireEvent.change(defaultProtoSelect, { target: { value: 'https' } });
    expect(within(previewRegion).getAllByText('HTTPS')).toHaveLength(6);
    expect(within(previewRegion).queryByText('SOCKS5')).toBeNull();

    // 3. Click "添加到代理池 (5)" -> calls importProxyContent with normalized URIs + defaultProtocol + deduplicate: true
    const addBtn = screen.getByRole('button', { name: '添加到代理池 (5)' });
    fireEvent.click(addBtn);

    await waitFor(() => {
      expect(importSpy).toHaveBeenCalledTimes(1);
      expect(pasteInput.value).toBe('');
      expect(screen.getByTestId('proxy-pool-status').textContent).toContain('已添加 5 条代理');
    });

    const firstCallArg = importSpy.mock.calls[0]![0];
    expect(firstCallArg.sourceName).toBe('代理池');
    expect(firstCallArg.kind).toBe('uri-list');
    expect(firstCallArg.defaultProtocol).toBe('https');
    expect(firstCallArg.deduplicate).toBe(true);
    expect(firstCallArg.contentOrUrl).toContain('https://u1:SecretPass1@198.51.100.10:6224');
    expect(firstCallArg.contentOrUrl).toContain('#US-Node-2');
    expect(firstCallArg.contentOrUrl).toContain('[2001:db8::1]:1080');

    // Verify Proxy Pool Nodes table populated with 5 nodes and ZERO plaintext password exposure anywhere in DOM
    const populatedRows = nodesRegion.querySelectorAll('tbody tr');
    expect(populatedRows).toHaveLength(5);
    expect(within(nodesRegion).getByRole('rowheader', { name: '198.51.100.10:6224' })).toBeTruthy();
    expect(within(nodesRegion).getByRole('rowheader', { name: 'US-Node-2' })).toBeTruthy();
    expect(within(nodesRegion).getByRole('rowheader', { name: '2001:db8::1:1080' })).toBeTruthy();
    expect(nodesRegion.textContent).not.toContain('SecretPass1');
    expect(document.body.textContent).not.toContain('SecretPass1');
    expect(document.body.innerHTML).not.toContain('SecretPass1');

    const storedState = await baseApi.getProxiesState();
    expect(storedState.nodes).toHaveLength(5);
    for (const node of storedState.nodes) {
      expect(node.secretRefId).toBeTruthy();
      expect(JSON.stringify(node)).not.toContain('SecretPass');
    }

    // 4. Uploading a .txt file via <input type="file"> auto-populates, sanitizes source name, & recognizes lines
    const fileInput = screen.getByLabelText(/选择代理文件/i) as HTMLInputElement;
    const txtContent = [
      '203.0.113.30:8000:u6:FilePass6',
      '203.0.113.31:8001:u7:FilePass7{EU-Edge}',
    ].join('\n');
    const txtFile = new File([txtContent], 'webshare-us-list.txt', { type: 'text/plain' });

    fireEvent.change(fileInput, { target: { files: [txtFile] } });

    await waitFor(() => {
      expect(pasteInput.value).toBe(txtContent);
      expect(screen.getByText('已识别 2 条')).toBeTruthy();
    });

    const sourceNameInput = screen.getByLabelText('代理来源名称') as HTMLInputElement;
    expect(sourceNameInput.value).toBe('webshare-us-list');
    expect(getDomTextExcludingTextarea()).not.toContain('FilePass6');
    expect(getDomTextExcludingTextarea()).not.toContain('FilePass7');

    fireEvent.click(screen.getByRole('button', { name: '添加到代理池 (2)' }));

    await waitFor(() => {
      expect(nodesRegion.querySelectorAll('tbody tr')).toHaveLength(7);
      expect(within(nodesRegion).getByText('EU-Edge')).toBeTruthy();
    });
    expect(document.body.textContent).not.toContain('FilePass6');
    expect(document.body.textContent).not.toContain('FilePass7');

    // 5. Strict 2 MiB file size guard rejects oversized file cleanly
    const oversizedFile = new File(['x'], 'too-big.txt', { type: 'text/plain' });
    Object.defineProperty(oversizedFile, 'size', { value: 2 * 1024 * 1024 + 1 });
    fireEvent.change(fileInput, { target: { files: [oversizedFile] } });
    expect((await screen.findByRole('alert')).textContent).toMatch(/2 MiB/);
  });

  it('toggles sidebar 中文 / EN UI switcher, syncs document.documentElement.lang and localStorage, and translates Sidebar, ProfilesView, ProxyPoolView, and ProfileFormModal', async () => {
    const { unmount } = render(<App />);

    // 1. Default UI language is 'zh' with document.documentElement.lang === 'zh-CN'
    expect(document.documentElement.lang).toBe('zh-CN');
    const langSwitcher = screen.getByRole('group', { name: '界面语言' });
    const zhBtn = within(langSwitcher).getByRole('button', { name: '中文' });
    const enBtn = within(langSwitcher).getByRole('button', { name: 'EN' });
    expect(zhBtn.getAttribute('aria-pressed')).toBe('true');
    expect(enBtn.getAttribute('aria-pressed')).toBe('false');
    expect(screen.getByText('环境管理')).toBeTruthy();
    expect(screen.getByText('隔离控制台')).toBeTruthy();

    // 2. Toggle to English -> updates document.documentElement.lang, persists localStorage, and translates Sidebar + ProfilesView
    fireEvent.click(enBtn);
    expect(document.documentElement.lang).toBe('en');
    expect(window.localStorage.getItem('claudedeck:ui-lang')).toBe('en');
    expect(enBtn.getAttribute('aria-pressed')).toBe('true');
    expect(zhBtn.getAttribute('aria-pressed')).toBe('false');

    expect(screen.getByText('Isolated Console')).toBeTruthy();
    expect(screen.getByRole('button', { name: /Profiles/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Accounts/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Proxies/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Workbenches/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Guardrails/i })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Isolated Profiles' })).toBeTruthy();

    const appearanceGroupEn = screen.getByRole('group', { name: 'Appearance' });
    expect(within(appearanceGroupEn).getByRole('button', { name: 'Light' })).toBeTruthy();
    expect(within(appearanceGroupEn).getByRole('button', { name: 'Auto' })).toBeTruthy();
    expect(within(appearanceGroupEn).getByRole('button', { name: 'Dark' })).toBeTruthy();

    // 3. Open ProfileFormModal in English -> crisp English labels and options
    const newProfileBtns = screen.getAllByRole('button', { name: 'New Profile' });
    fireEvent.click(newProfileBtns[0]!);
    const modalEn = screen.getByRole('dialog', { name: 'New Isolated Profile' });
    expect(within(modalEn).getByLabelText('Profile Name')).toBeTruthy();
    expect(within(modalEn).getByLabelText('Guest Language')).toBeTruthy();
    expect(within(modalEn).getByRole('option', { name: /English · Default/i })).toBeTruthy();
    expect(within(modalEn).getByRole('option', { name: /Simplified Chinese/i })).toBeTruthy();
    fireEvent.click(within(modalEn).getByRole('button', { name: 'Cancel' }));

    // 4. Switch to ProxyPoolView in English -> clean English headers & quick import
    fireEvent.click(screen.getByRole('button', { name: /Proxies/i }));
    expect(await screen.findByRole('heading', { name: 'Proxy Pool & Chains' })).toBeTruthy();
    expect(screen.getByLabelText('Paste proxy list')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Add to Pool' })).toBeTruthy();
    await waitFor(() => {
      expect(
        screen.getByText('Mihomo Not Installed (Optional for VLESS/Trojan/Hysteria2)'),
      ).toBeTruthy();
      expect(screen.getByText('Pure-Node HTTP/SOCKS5 Bridge Fallback Active')).toBeTruthy();
      expect(screen.getByText('Release Asset:')).toBeTruthy();
      expect(screen.getByText('Target Path:')).toBeTruthy();
      expect(screen.getByText('Official Releases URL:')).toBeTruthy();
    });

    // 5. Toggle back to Chinese -> restores zh-CN, localStorage, and Chinese copy across views
    fireEvent.click(zhBtn);
    expect(document.documentElement.lang).toBe('zh-CN');
    expect(window.localStorage.getItem('claudedeck:ui-lang')).toBe('zh');
    expect(zhBtn.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByRole('button', { name: /代理与链路/i })).toBeTruthy();
    expect(screen.getByRole('heading', { name: /代理与链路/i })).toBeTruthy();
    expect(screen.getByLabelText('批量粘贴代理 IP')).toBeTruthy();

    // 6. Cross-window storage event syncs UI language cleanly
    act(() => {
      window.dispatchEvent(
        new StorageEvent('storage', {
          key: 'claudedeck:ui-lang',
          newValue: 'en',
        }),
      );
    });
    expect(document.documentElement.lang).toBe('en');
    expect(screen.getByRole('heading', { name: 'Proxy Pool & Chains' })).toBeTruthy();

    // 7. Re-mounting hydrates persisted 'en' language from localStorage
    unmount();
    window.localStorage.setItem('claudedeck:ui-lang', 'en');
    render(<App />);
    expect(document.documentElement.lang).toBe('en');
    expect(screen.getByRole('heading', { name: 'Isolated Profiles' })).toBeTruthy();
  });

  it('supports explicit zh_CN guest locale opt-in in ProfileFormModal and maintains full mock-bridge parity across egress, runtime, diagnostics, audit, and dispatch', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'ZH-Locale-Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-SJC-Exit',
    });
    window.claudedeck = baseApi;

    render(<App />);

    // Open New Profile modal and select Simplified Chinese (zh_CN)
    const createBtns = await screen.findAllByRole('button', { name: /\+ 新建隔离环境/i });
    fireEvent.click(createBtns[0]!);

    const dialog = screen.getByRole('dialog', { name: /新建隔离环境/i });
    fireEvent.change(within(dialog).getByLabelText(/环境名称/i), {
      target: { value: 'Claude-ZH-OptIn-01' },
    });

    const localeSelect = within(dialog).getByLabelText(/英文语言策略|语言策略/i) as HTMLSelectElement;
    expect(localeSelect.value).toBe('en_US');
    expect(within(dialog).queryByTestId('profile-locale-zh-hint')).toBeNull();

    // Select zh_CN -> explicit opt-in amber hint appears
    fireEvent.change(localeSelect, { target: { value: 'zh_CN' } });
    expect(localeSelect.value).toBe('zh_CN');
    const zhHint = within(dialog).getByTestId('profile-locale-zh-hint');
    expect(zhHint.textContent).toContain('zh_CN.UTF-8');
    expect(zhHint.textContent).toContain('绝不继承宿主机变量');

    const proxySelect = within(dialog).getByLabelText(/目标节点 \/ 代理链/i) as HTMLSelectElement;
    fireEvent.change(proxySelect, { target: { value: proxies.nodes[0]!.id } });

    fireEvent.click(within(dialog).getByRole('button', { name: /创建隔离环境/i }));

    await waitFor(() => {
      expect(screen.getByText('Claude-ZH-OptIn-01')).toBeTruthy();
    });

    // Verify created profile has zh_CN localeMode, resolvedLocale, and resolvedBrowserLang
    const profiles = await baseApi.listProfiles();
    const created = profiles.find((p) => p.name === 'Claude-ZH-OptIn-01');
    expect(created).toBeTruthy();
    expect(created!.geo.localeMode).toBe('zh_CN');
    expect(created!.geo.resolvedLocale).toBe('zh_CN.UTF-8');
    expect(created!.geo.resolvedBrowserLang).toBe('zh-CN');

    // Verify egress, runtime env, diagnostics, fleet audit, and smart dispatch all honor explicit zh_CN
    const egress = await baseApi.verifyProfileEgress(created!.id);
    expect(egress.ok).toBe(true);
    expect(egress.alignedLocale).toBe('zh_CN.UTF-8');
    expect(egress.alignedBrowserLang).toBe('zh-CN');

    const runtime = await baseApi.startProfileRuntime(created!.id);
    expect(runtime.appliedEnv.LANG).toBe('zh_CN.UTF-8');
    expect(runtime.appliedEnv.LC_ALL).toBe('zh_CN.UTF-8');

    const diag = await baseApi.getProfileDiagnostics(created!.id);
    expect(diag.securityChecks.find((c) => c.id === 'tz-locale-aligned')?.passed).toBe(true);

    const audit = await baseApi.runFleetIsolationAudit!();
    expect(audit.findings.filter((f) => f.category === 'geo-alignment')).toHaveLength(0);

    await baseApi.updateClaudeAccountMeta!({
      profileId: created!.id,
      desktopAuthorized: true,
      autoDispatch: true,
    });
    const dispatch = await baseApi.dispatchNextClaudeAccount!({ strategy: 'balanced' });
    expect(dispatch.selectedProfileId).toBe(created!.id);
  });

  it('prevents runningProfiles[0] from hijacking selected stopped profile in ActiveWorkbenchView, redacts bundleDir home path, and disables IsolatedWindowControlBar while busy', async () => {
    expect(redactHostHomeForDisplay('/Users/alice/.claudedeck/runtimes/p1')).toBe(
      '~/.claudedeck/runtimes/p1',
    );
    expect(redactHostHomeForDisplay('/home/ubuntu/claudedeck/runtimes/p2/')).toBe(
      '~/claudedeck/runtimes/p2',
    );
    expect(redactHostHomeForDisplay('C:\\Users\\bob\\AppData\\Local\\claudedeck')).toBe(
      '~\\AppData\\Local\\claudedeck',
    );
    expect(redactHostHomeForDisplay('/var/lib/claudedeck/runtimes/p3')).toBe(
      '/var/lib/claudedeck/runtimes/p3',
    );

    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Workbench Hijack Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
        'socks5://u:p@sg-relay.isp.example.net:1080#SG-Exit',
      ].join('\n'),
    });

    const runningProfA = await baseApi.createProfile({
      name: 'Running-Profile-Alpha',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const stoppedProfB = await baseApi.createProfile({
      name: 'Stopped-Profile-Beta',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[1]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [
        { hostPath: '/workspace-host/beta-repo', guestAlias: 'beta-repo', readOnly: true },
      ],
    });

    const rtA = await baseApi.startProfileRuntime(runningProfA.id);
    const profiles = await baseApi.listProfiles();

    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      getRuntimeStatus: vi.fn(async (pid: string) => {
        if (pid === runningProfA.id) {
          return {
            ...rtA,
            bundleDir: '/Users/secretuser/Library/Application Support/claudedeck/runtimes/alpha',
          };
        }
        return null;
      }),
    };

    const { rerender } = render(
      <ActiveWorkbenchView
        profiles={profiles}
        selectedProfileId={stoppedProfB.id}
        busyProfileIds={new Set([stoppedProfB.id])}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
      />,
    );

    // 1. Stopped Profile B MUST be rendered (NOT hijacked by runningProfA!)
    expect(
      screen.getByRole('heading', {
        name: /Stopped-Profile-Beta/,
      }),
    ).toBeTruthy();
    expect(screen.getAllByText(new RegExp(stoppedProfB.fingerprint.hostname)).length).toBeGreaterThan(0);
    const launchBtn = screen.getAllByRole('button', {
      name: /启动实例/i,
    })[0] as HTMLButtonElement;
    expect(launchBtn.disabled).toBe(true);

    // 2. External IsolatedWindow buttons MUST also be disabled when busyProfileIds contains activeProfile.id
    const openClaudeWinBtns = screen.getAllByRole('button', {
      name: /打开 Claude\.ai 独立隔离窗口/i,
    }) as HTMLButtonElement[];
    const verifyIpBtns = screen.getAllByRole('button', {
      name: /出口 IP 核验/i,
    }) as HTMLButtonElement[];
    expect(openClaudeWinBtns[0]!.disabled).toBe(true);
    expect(verifyIpBtns[0]!.disabled).toBe(true);

    // Clear busy state on Stopped-Profile-Beta -> shows beta-repo mount!
    rerender(
      <ActiveWorkbenchView
        profiles={profiles}
        selectedProfileId={stoppedProfB.id}
        busyProfileIds={new Set()}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
      />,
    );
    expect(openClaudeWinBtns[0]!.disabled).toBe(false);
    expect(
      await screen.findByRole('button', { name: /\/workspace\/projects\/beta-repo/i }),
    ).toBeTruthy();

    // 3. Switch to Running-Profile-Alpha -> bundleDir redacts /Users/secretuser to ~
    rerender(
      <ActiveWorkbenchView
        profiles={profiles}
        selectedProfileId={runningProfA.id}
        busyProfileIds={new Set()}
        api={customApi}
        onSelectProfileId={vi.fn()}
        onLaunchProfile={vi.fn()}
        onStopProfile={vi.fn()}
      />,
    );
    await waitFor(() => {
      expect(
        screen.getByText(/~\/Library\/Application Support\/claudedeck\/runtimes\/alpha\/nftables\.conf/),
      ).toBeTruthy();
    });
    expect(document.body.textContent).not.toContain('secretuser');
  });

  it('keeps VncPopoutView mounted across 中文 ↔ EN switches, silently refreshes rotated credentials via onStateChanged without dropping healthy sessions, and renders draggable titlebar', async () => {
    const wsInstances: Array<{
      url: string;
      readyState: number;
      close: ReturnType<typeof vi.fn>;
      onopen: (() => void) | null;
      onmessage: ((ev: { data: unknown }) => void) | null;
      onerror: (() => void) | null;
      onclose: ((ev: { code?: number }) => void) | null;
    }> = [];

    class MockPopoutWs {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSING = 2;
      static readonly CLOSED = 3;
      url: string;
      binaryType = 'blob';
      readyState = MockPopoutWs.CONNECTING;
      send = vi.fn();
      close = vi.fn(() => {
        this.readyState = MockPopoutWs.CLOSED;
      });
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: (() => void) | null = null;
      onclose: ((ev: { code?: number }) => void) | null = null;
      constructor(url: string) {
        this.url = url;
        wsInstances.push(this);
      }
    }

    const originalWebSocket = globalThis.WebSocket;
    (globalThis as unknown as { WebSocket: unknown }).WebSocket = MockPopoutWs;

    try {
      const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
      const proxies = await baseApi.importProxyContent({
        sourceName: 'Popout Pool',
        kind: 'uri-list',
        contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Popout',
      });
      const prof = await baseApi.createProfile({
        name: 'Popout-Desktop-01',
        group: 'Prod',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'local-container',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: proxies.nodes[0]!.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      const stateListeners = new Set<() => void>();
      let currentWsEndpoint: string | null = null;
      let currentWsToken: string | null = null;
      let currentAuthPass: string | null = null;
      let currentRunning = false;

      const rtTemplate = await baseApi.startProfileRuntime(prof.id);
      const listProfilesSpy = vi.fn(async () => {
        const list = await baseApi.listProfiles();
        return list.map((p) =>
          p.id === prof.id ? { ...p, status: currentRunning ? ('running' as const) : ('stopped' as const) } : p,
        );
      });
      const getRuntimeStatusSpy = vi.fn(async (pid: string) => {
        if (pid !== prof.id || !currentRunning) return null;
        return {
          ...rtTemplate,
          status: 'running' as const,
          vncWsEndpoint: currentWsEndpoint,
          vncWsToken: currentWsToken,
          vncAuthPassword: currentAuthPass,
        };
      });

      window.claudedeck = {
        ...baseApi,
        listProfiles: listProfilesSpy,
        getRuntimeStatus: getRuntimeStatusSpy,
        onStateChanged: (cb: () => void) => {
          stateListeners.add(cb);
          return () => {
            stateListeners.delete(cb);
          };
        },
      };

      const { unmount } = render(
        <LocaleProvider>
          <VncPopoutView profileId={prof.id} />
        </LocaleProvider>,
      );

      // 1. Not-running error state renders draggable titlebar and localizes dynamically without re-fetching
      await waitFor(() => {
        expect(screen.getByTestId('vnc-popout-titlebar')).toBeTruthy();
        expect(screen.getByText(/未运行或 VNC 通道尚未就绪/)).toBeTruthy();
      });
      const callsAfterInit = getRuntimeStatusSpy.mock.calls.length;

      act(() => {
        window.dispatchEvent(
          new StorageEvent('storage', { key: 'claudedeck:ui-lang', newValue: 'en' }),
        );
      });
      expect(screen.getByText(/Isolated Linux desktop runtime is not running/i)).toBeTruthy();
      expect(getRuntimeStatusSpy).toHaveBeenCalledTimes(callsAfterInit);

      // 2. Profile starts in main window -> onStateChanged mounts VncCanvasViewer and auto-connects
      currentRunning = true;
      currentWsEndpoint = 'ws://127.0.0.1:46001/vnc';
      currentWsToken = 'popout-token-v1';
      currentAuthPass = 'popout-pass-v1';

      await act(async () => {
        for (const fn of stateListeners) fn();
        await Promise.resolve();
      });

      await waitFor(() => {
        expect(wsInstances).toHaveLength(1);
      });
      expect(wsInstances[0]!.url).toBe('ws://127.0.0.1:46001/vnc?token=popout-token-v1');
      wsInstances[0]!.readyState = MockPopoutWs.OPEN;
      act(() => {
        wsInstances[0]!.onopen?.();
      });

      // 3. Toggling UI language EN -> 中文 -> EN MUST NOT re-run loadSession, unmount VncCanvasViewer, or close WS!
      const callsBeforeLangFlip = getRuntimeStatusSpy.mock.calls.length;
      act(() => {
        window.dispatchEvent(
          new StorageEvent('storage', { key: 'claudedeck:ui-lang', newValue: 'zh' }),
        );
        window.dispatchEvent(
          new StorageEvent('storage', { key: 'claudedeck:ui-lang', newValue: 'en' }),
        );
      });
      expect(getRuntimeStatusSpy).toHaveBeenCalledTimes(callsBeforeLangFlip);
      expect(wsInstances[0]!.close).not.toHaveBeenCalled();
      expect(wsInstances).toHaveLength(1);

      // 4. Unrelated onStateChanged while wsEndpoint is unchanged keeps healthy WS alive!
      await act(async () => {
        for (const fn of stateListeners) fn();
        await Promise.resolve();
      });
      await waitFor(() => {
        expect(getRuntimeStatusSpy.mock.calls.length).toBeGreaterThan(callsBeforeLangFlip);
      });
      expect(wsInstances[0]!.close).not.toHaveBeenCalled();
      expect(wsInstances).toHaveLength(1);

      // 5. Profile restarts in main window with rotated wsEndpoint & token -> silently reconnects without loading splash!
      currentWsEndpoint = 'ws://127.0.0.1:46002/vnc';
      currentWsToken = 'popout-token-v2';
      currentAuthPass = 'popout-pass-v2';

      await act(async () => {
        for (const fn of stateListeners) fn();
        await Promise.resolve();
      });

      await waitFor(() => {
        expect(wsInstances).toHaveLength(2);
      });
      expect(wsInstances[0]!.close).toHaveBeenCalledTimes(1);
      expect(wsInstances[1]!.url).toBe('ws://127.0.0.1:46002/vnc?token=popout-token-v2');
      expect(document.body.textContent).not.toContain('popout-token-v2');
      expect(document.body.textContent).not.toContain('popout-pass-v2');

      unmount();
      expect(stateListeners.size).toBe(0);
    } finally {
      (globalThis as unknown as { WebSocket: unknown }).WebSocket = originalWebSocket;
    }
  });

  it('uses node.dedupKey for vault-safe proxy deduplication and renders English line.reasonEn in ProxyPoolView', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const imported = await baseApi.importProxyContent({
      sourceName: 'Vault Dedup Pool',
      kind: 'uri-list',
      contentOrUrl: '198.51.100.55:8000:vaultuser:VaultSecret99{US-Vault-Node}',
    });

    // Confirm mock-bridge populated dedupKey and never stored plaintext password in outboundConfig
    expect(imported.nodes).toHaveLength(1);
    const storedNode = imported.nodes[0]!;
    expect(storedNode.dedupKey).toBeTruthy();
    expect(JSON.stringify(storedNode.outboundConfig)).not.toContain('VaultSecret99');
    expect(storedNode.dedupKey).not.toContain('VaultSecret99');

    window.claudedeck = baseApi;
    render(<App />);

    // Navigate to ProxyPoolView
    fireEvent.click(await screen.findByRole('button', { name: /代理与链路/i }));
    const pasteInput = await screen.findByLabelText('批量粘贴代理 IP');

    // Paste the exact same authenticated line + 1 invalid line
    fireEvent.change(pasteInput, {
      target: {
        value: [
          '198.51.100.55:8000:vaultuser:VaultSecret99',
          'invalid-proxy-line-xyz',
        ].join('\n'),
      },
    });

    // Vault-safe node.dedupKey detects duplicate even though password is in SecretVault!
    expect(screen.getByText('重复 1 条')).toBeTruthy();
    expect(screen.getByText('无效 1 条')).toBeTruthy();
    const previewRegion = screen.getByRole('region', { name: '自动识别代理预览' });
    expect(within(previewRegion).getByText(/与已有代理或本批次内条目重复/)).toBeTruthy();
    expect(within(previewRegion).getByText(/格式无法识别/)).toBeTruthy();

    // Switch UI language to English -> renders line.reasonEn instead of hardcoded Chinese!
    const langSwitcher = screen.getByRole('group', { name: '界面语言' });
    fireEvent.click(within(langSwitcher).getByRole('button', { name: 'EN' }));

    const previewRegionEn = screen.getByRole('region', { name: 'Auto-Detected Proxy Preview' });
    expect(
      within(previewRegionEn).getByText(/Duplicate of an existing proxy or earlier entry/i),
    ).toBeTruthy();
    expect(
      within(previewRegionEn).getByText(/Unrecognized proxy format/i),
    ).toBeTruthy();
  });

  it('guards rapid double-clicks with ref-counted busyProfileIds & sync inFlight guard, and refreshes App + ActiveWorkbenchView on onStateChanged', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Sync Guard Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Guard',
    });
    const prof = await baseApi.createProfile({
      name: 'Guard-Profile-01',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    let resolveStart!: (val: Awaited<ReturnType<ClaudeDeckBridgeApi['startProfileRuntime']>>) => void;
    const pendingStart = new Promise<Awaited<ReturnType<ClaudeDeckBridgeApi['startProfileRuntime']>>>(
      (resolve) => {
        resolveStart = resolve;
      },
    );
    let resolveBatchVerify!: (val: VerifyAllProfilesEgressResult) => void;
    const pendingBatchVerify = new Promise<VerifyAllProfilesEgressResult>((resolve) => {
      resolveBatchVerify = resolve;
    });

    const startSpy = vi.fn(() => pendingStart);
    const verifySingleSpy = vi.spyOn(baseApi, 'verifyProfileEgress');
    const verifyAllSpy = vi.fn(() => pendingBatchVerify);
    const stateListeners = new Set<() => void>();

    window.claudedeck = {
      ...baseApi,
      startProfileRuntime: startSpy,
      verifyAllProfilesEgress: verifyAllSpy,
      onStateChanged: (cb: () => void) => {
        stateListeners.add(cb);
        return () => {
          stateListeners.delete(cb);
        };
      },
    };

    const { unmount } = render(<App />);
    await screen.findByText('Guard-Profile-01');

    // 1. Synchronous double-click on Launch + click on Verify IP while Launch is in-flight -> ONLY 1 startProfileRuntime call and 0 verifyProfileEgress calls!
    const launchBtn = screen.getByRole('button', { name: /启动 \(Launch\)/i }) as HTMLButtonElement;
    const verifyBtn = screen.getByRole('button', { name: /测出口 \(Verify IP & TZ\)/i });
    fireEvent.click(launchBtn);
    fireEvent.click(launchBtn);
    fireEvent.click(verifyBtn);
    expect(startSpy).toHaveBeenCalledTimes(1);
    expect(verifySingleSpy).not.toHaveBeenCalled();

    // Overlap a fleet-wide Verify All Egress -> increments ref-counted busy counter from 1 -> 2!
    fireEvent.click(screen.getByRole('button', { name: /批量验证出口/i }));
    expect(verifyAllSpy).toHaveBeenCalledTimes(1);

    // Finish batch verify first -> profile MUST remain busy because startProfileRuntime is still in flight!
    await act(async () => {
      resolveBatchVerify({
        checkedAt: new Date().toISOString(),
        total: 1,
        verifiedCount: 1,
        failedCount: 0,
        skippedCount: 0,
        results: [{ profileId: prof.id, profileName: prof.name, status: 'verified', egress: null }],
      });
      await pendingBatchVerify;
      await Promise.resolve();
    });
    expect(launchBtn.disabled).toBe(true);

    // Now finish startProfileRuntime -> switches to Active Workbenches
    const realRt = await baseApi.startProfileRuntime(prof.id);
    await baseApi.openIsolatedWindow({ profileId: prof.id, target: 'claude-web' });
    await act(async () => {
      resolveStart(realRt);
      await pendingStart;
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(screen.getByTestId('workbench-nav-overview')).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId('workbench-nav-overview'));

    await waitFor(() => {
      expect(
        screen.getByRole('status', { name: 'Isolated Window Live Telemetry' }),
      ).toBeTruthy();
    });

    // 2. Simulate OS-closed isolated window + background runtime stop via onStateChanged
    await baseApi.closeIsolatedWindow(prof.id);
    await baseApi.stopProfileRuntime(prof.id);

    await act(async () => {
      for (const fn of stateListeners) fn();
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(
        screen.queryByRole('status', { name: 'Isolated Window Live Telemetry' }),
      ).toBeNull();
      expect(screen.getByRole('button', { name: /启动实例 \(Launch Runtime\)/i })).toBeTruthy();
    });

    unmount();
    expect(stateListeners.size).toBe(0);
  });

  it('applies mount edits transactionally in ProfileFormModal, auto-adds pending mount path on Save, locks running profile fields, and rejects uppercase .SSH/.Claude', async () => {
    // 1. Case-insensitive forbidden mount path checks in validateMountPathClientPreview
    expect(validateMountPathClientPreview('/Users/alice/.SSH', 'ssh-keys')).toMatch(/dot-directories/i);
    expect(validateMountPathClientPreview('/Users/alice/.Claude', 'claude-cfg')).toMatch(/dot-directories/i);
    expect(validateMountPathClientPreview('/Users/alice/LIBRARY/Caches', 'caches')).toMatch(/forbidden/i);
    expect(validateMountPathClientPreview('/SYSTEM/Library', 'sys')).toMatch(/forbidden/i);

    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Modal Tx Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Modal',
    });
    const prof = await baseApi.createProfile({
      name: 'Tx-Mount-Profile',
      group: 'Prod',
      tags: ['v1'],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [
        { hostPath: '/workspace-host/orig-app', guestAlias: 'orig-app', readOnly: false },
      ],
    });

    const addMountSpy = vi.spyOn(baseApi, 'addAuthorizedMount');
    const removeMountSpy = vi.spyOn(baseApi, 'removeAuthorizedMount');
    window.claudedeck = baseApi;

    render(<App />);
    await screen.findByText('Tx-Mount-Profile');

    // 2. Open Edit Modal -> Remove orig-app + Add temp-app -> Click Cancel -> ZERO IPC mutations!
    fireEvent.click(screen.getByRole('button', { name: /编辑 \(Edit\)/i }));
    const editDialog1 = screen.getByRole('dialog', { name: /编辑隔离环境 · Tx-Mount-Profile/i });
    fireEvent.click(within(editDialog1).getByRole('button', { name: /Remove mount orig-app/i }));
    fireEvent.change(within(editDialog1).getByLabelText(/宿主机项目路径/i), {
      target: { value: '/workspace-host/temp-app' },
    });
    fireEvent.click(within(editDialog1).getByRole('button', { name: /添加挂载 \(Add Mount\)/i }));
    expect(within(editDialog1).getByText('/workspace/projects/temp-app')).toBeTruthy();
    expect(addMountSpy).not.toHaveBeenCalled();
    expect(removeMountSpy).not.toHaveBeenCalled();

    fireEvent.click(within(editDialog1).getByRole('button', { name: /取消 \(Cancel\)/i }));
    expect(addMountSpy).not.toHaveBeenCalled();
    expect(removeMountSpy).not.toHaveBeenCalled();
    const unchanged = (await baseApi.listProfiles()).find((p) => p.id === prof.id)!;
    expect(unchanged.authorizedMounts.map((m) => m.guestAlias)).toEqual(['orig-app']);

    // 3. Re-open Edit Modal -> test pending mount path validation & auto-add on Save without clicking "+ Add Mount"
    fireEvent.click(screen.getByRole('button', { name: /编辑 \(Edit\)/i }));
    const editDialog2 = screen.getByRole('dialog', { name: /编辑隔离环境 · Tx-Mount-Profile/i });

    // Remove orig-app locally
    fireEvent.click(within(editDialog2).getByRole('button', { name: /Remove mount orig-app/i }));
    expect(removeMountSpy).not.toHaveBeenCalled();

    // Type forbidden uppercase /Users/alice/.SSH into #pf-mount-path and click Save directly -> blocked!
    const pathInput = within(editDialog2).getByLabelText(/宿主机项目路径/i);
    fireEvent.change(pathInput, { target: { value: '/Users/alice/.SSH' } });
    fireEvent.click(within(editDialog2).getByRole('button', { name: /保存修改/i }));
    expect(within(editDialog2).getByRole('alert').textContent).toMatch(/dot-directories/i);
    expect(removeMountSpy).not.toHaveBeenCalled();

    // Now type valid pending path WITHOUT clicking "+ Add Mount" and click Save -> auto-added transactionally!
    const aliasInput = within(editDialog2).getByLabelText(/容器内别名/i);
    fireEvent.change(aliasInput, { target: { value: '' } });
    fireEvent.change(pathInput, { target: { value: '/workspace-host/pending-saved-app' } });
    fireEvent.click(within(editDialog2).getByRole('button', { name: /保存修改/i }));

    await waitFor(() => {
      expect(removeMountSpy).toHaveBeenCalledTimes(1);
      expect(addMountSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/\/workspace\/projects\/pending-saved-app/)).toBeTruthy();
    });

    // 4. Start profile -> open Edit Modal while running -> runtime/locale/proxy/cc fields are locked with bilingual hint
    fireEvent.click(screen.getByRole('button', { name: /启动 \(Launch\)/i }));
    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'Workbench Views' })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: /环境管理/i }));
    fireEvent.click(await screen.findByRole('button', { name: /编辑 \(Edit\)/i }));

    const runningDialog = screen.getByRole('dialog', { name: /编辑隔离环境 · Tx-Mount-Profile/i });
    expect(within(runningDialog).getByTestId('running-profile-lock-hint').textContent).toContain(
      '运行中的隔离环境已锁定代理与语言配置，请先停止实例再修改',
    );
    expect(
      (within(runningDialog).getByLabelText(/隔离运行模式/i) as HTMLSelectElement).disabled,
    ).toBe(true);
    expect(
      (within(runningDialog).getByLabelText(/语言策略/i) as HTMLSelectElement).disabled,
    ).toBe(true);
    expect(
      (within(runningDialog).getByLabelText(/路由模式/i) as HTMLSelectElement).disabled,
    ).toBe(true);
    expect(
      (within(runningDialog).getByLabelText(/目标节点 \/ 代理链/i) as HTMLSelectElement).disabled,
    ).toBe(true);
    expect(
      (within(runningDialog).getByLabelText(/期望出口国家守卫/i) as HTMLInputElement).disabled,
    ).toBe(true);

    // Renaming while running still succeeds cleanly without touching locked security fields or mounts!
    fireEvent.change(within(runningDialog).getByLabelText(/环境名称/i), {
      target: { value: 'Tx-Mount-Profile-Renamed' },
    });
    fireEvent.click(within(runningDialog).getByRole('button', { name: /保存修改/i }));
    await waitFor(() => {
      expect(
        within(screen.getByRole('region', { name: 'Isolated Claude Profiles' })).getByText(
          'Tx-Mount-Profile-Renamed',
        ),
      ).toBeTruthy();
    });
  });

  it('localizes responsive data-label attributes & remaining badges across ProfilesView, AccountPoolView, SecurityGuardrailsView, and enforces responsive CSS rules', async () => {
    // 1. Verify required responsive & WebKit CSS rules in styles.css
    const fsMod = (await import('node:fs/promises' as string)) as {
      readFile: (path: string, encoding: string) => Promise<string>;
    };
    let stylesCssText: string;
    try {
      stylesCssText = await fsMod.readFile('src/renderer/styles.css', 'utf8');
    } catch {
      stylesCssText = await fsMod.readFile('apps/desktop/src/renderer/styles.css', 'utf8');
    }
    expect(stylesCssText).toContain('::-webkit-search-cancel-button');
    expect(stylesCssText).toContain('::-webkit-search-decoration');
    expect(stylesCssText).toMatch(/\.deck-table thead th:first-child\s*\{[^}]*left:\s*0;[^}]*z-index:\s*3;/s);
    expect(stylesCssText).toMatch(/@media \(width < 900px\)\s*\{[\s\S]*?\.rail-footer\s*\{\s*display:\s*flex;/);
    expect(stylesCssText).toMatch(/\.vnc-popout-titlebar\s*\{[^}]*block-size:\s*38px;[^}]*-webkit-app-region:\s*drag;/s);

    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'i18n Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-i18n',
    });
    await baseApi.createProfile({
      name: 'Bilingual-Profile-01',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    window.claudedeck = baseApi;

    render(<App />);
    await screen.findByText('Bilingual-Profile-01');

    // 2. Check Chinese localized badges & data-label attributes in ProfilesView
    const profilesTable = screen.getByRole('region', { name: 'Isolated Claude Profiles' });
    expect(within(profilesTable).getByText('本地容器')).toBeTruthy();
    expect(within(profilesTable).getByText('出口待核验')).toBeTruthy();
    const zhProfCells = profilesTable.querySelectorAll('tbody tr:first-child td');
    expect(zhProfCells[0]?.getAttribute('data-label')).toBe('设备指纹');
    expect(zhProfCells[1]?.getAttribute('data-label')).toBe('出口与时区');
    expect(zhProfCells[2]?.getAttribute('data-label')).toBe('项目挂载');
    expect(zhProfCells[3]?.getAttribute('data-label')).toBe('状态与操作');

    // 3. Check Chinese localized badges & data-label attributes in AccountPoolView
    fireEvent.click(screen.getByRole('button', { name: /账号池与调度/i }));
    const accountsTable = await screen.findByRole('region', { name: 'Claude Account Pool' });
    expect(within(accountsTable).getByText('未设置方案')).toBeTruthy();
    expect(within(accountsTable).getByText('空闲（0 个活跃会话）')).toBeTruthy();
    const zhAcctCells = accountsTable.querySelectorAll('tbody tr:first-child td');
    expect(zhAcctCells[0]?.getAttribute('data-label')).toBe('授权状态');
    expect(zhAcctCells[1]?.getAttribute('data-label')).toBe('5h / 7d 额度水位');
    expect(zhAcctCells[2]?.getAttribute('data-label')).toBe('出口与时区');
    expect(zhAcctCells[3]?.getAttribute('data-label')).toBe('自动调度');
    expect(zhAcctCells[4]?.getAttribute('data-label')).toBe('操作');

    // 4. Switch to English -> data-labels & badges flip cleanly to English across AccountPoolView, ProfilesView, and SecurityGuardrailsView
    const langSwitcher = screen.getByRole('group', { name: '界面语言' });
    fireEvent.click(within(langSwitcher).getByRole('button', { name: 'EN' }));

    const enAcctCells = accountsTable.querySelectorAll('tbody tr:first-child td');
    expect(enAcctCells[0]?.getAttribute('data-label')).toBe('Authorization');
    expect(enAcctCells[1]?.getAttribute('data-label')).toBe('5h / 7d Quota');
    expect(enAcctCells[2]?.getAttribute('data-label')).toBe('Egress & Locale');
    expect(enAcctCells[3]?.getAttribute('data-label')).toBe('Auto-Dispatch');
    expect(enAcctCells[4]?.getAttribute('data-label')).toBe('Actions');
    expect(within(accountsTable).getByText('Unspecified Plan')).toBeTruthy();

    const primaryNav = screen.getByRole('navigation', { name: 'Primary Console Navigation' });
    fireEvent.click(within(primaryNav).getByRole('button', { name: /Profiles/i }));
    const profilesTableEn = await screen.findByRole('region', { name: 'Isolated Claude Profiles' });
    const enProfCells = profilesTableEn.querySelectorAll('tbody tr:first-child td');
    expect(enProfCells[0]?.getAttribute('data-label')).toBe('Fingerprint');
    expect(enProfCells[1]?.getAttribute('data-label')).toBe('Egress & Locale');
    expect(enProfCells[2]?.getAttribute('data-label')).toBe('Jailed Mounts');
    expect(enProfCells[3]?.getAttribute('data-label')).toBe('Status & Actions');
    expect(within(profilesTableEn).getByText('Local Container')).toBeTruthy();

    fireEvent.click(within(primaryNav).getByRole('button', { name: /Guardrails/i }));
    expect(await screen.findByRole('heading', { name: 'Security Guardrails' })).toBeTruthy();
    await waitFor(() => {
      expect(screen.getByText('Host Runtime Capabilities Matrix')).toBeTruthy();
      expect(screen.getByText('Zero Host TZ / Env Leak')).toBeTruthy();
    });
  });

  it('tracks rolled-back mount UUIDs across ProfileFormModal retries, reports accurate added count on duplicate quick-import, and resets expired 5h quota windows in AccountPoolView & mock-bridge', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Rollback Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u1:SecretPass1@198.51.100.10:6224#US-Rollback-Node',
    });
    const prof = await baseApi.createProfile({
      name: 'Rollback-Retry-Profile',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [
        { hostPath: '/workspace-host/orig-rollback-app', guestAlias: 'orig-app', readOnly: false },
      ],
    });
    const originalMountId = prof.authorizedMounts[0]!.id;

    // Set an EXPIRED quotaResetAt with high 98% fiveHourUsagePercent -> should display & dispatch as 0%
    await baseApi.updateClaudeAccountMeta({
      profileId: prof.id,
      email: 'expired-window@example.com',
      plan: 'Max 5x',
      desktopAuthorized: true,
      codeAuthorized: true,
      autoDispatch: true,
      fiveHourUsagePercent: 98,
      sevenDayUsagePercent: 25,
      quotaResetAt: new Date(Date.now() - 60_000).toISOString(),
    });
    await baseApi.verifyProfileEgress(prof.id);

    // 1. Expired quotaResetAt allows dispatchNextClaudeAccount even though stored fiveHourUsagePercent was 98%
    const dispatched = await baseApi.dispatchNextClaudeAccount({
      strategy: 'balanced',
    });
    expect(dispatched.selectedProfileId).toBe(prof.id);

    // Fail ONLY the first addAuthorizedMount for '/workspace-host/bad-second-app' to trigger rollback of 'orig-app'
    const realAddMount = baseApi.addAuthorizedMount.bind(baseApi);
    let failNextBadAdd = true;
    vi.spyOn(baseApi, 'addAuthorizedMount').mockImplementation(async (profileId, mount) => {
      if (failNextBadAdd && mount.hostPath === '/workspace-host/bad-second-app') {
        failNextBadAdd = false;
        throw new Error('Simulated host mount permission failure');
      }
      return realAddMount(profileId, mount);
    });
    const removeMountSpy = vi.spyOn(baseApi, 'removeAuthorizedMount');
    window.claudedeck = baseApi;

    render(<App />);
    await screen.findByText('Rollback-Retry-Profile');

    // 2. Open Edit Modal -> delete orig-app + add bad-second-app -> Save #1 fails & rolls back orig-app under a NEW UUID!
    fireEvent.click(screen.getByRole('button', { name: /编辑 \(Edit\)/i }));
    const dialog = screen.getByRole('dialog', { name: /编辑隔离环境 · Rollback-Retry-Profile/i });
    fireEvent.click(within(dialog).getByRole('button', { name: /Remove mount orig-app/i }));
    const pathInput = within(dialog).getByLabelText(/宿主机项目路径/i);
    fireEvent.change(pathInput, { target: { value: '/workspace-host/bad-second-app' } });
    fireEvent.click(within(dialog).getByRole('button', { name: /添加挂载 \(Add Mount\)/i }));
    fireEvent.click(within(dialog).getByRole('button', { name: /保存修改/i }));

    await waitFor(() => {
      expect(within(dialog).getByRole('alert').textContent).toContain(
        'Simulated host mount permission failure',
      );
    });

    const rolledBackProfile = (await baseApi.listProfiles()).find((p) => p.id === prof.id)!;
    expect(rolledBackProfile.authorizedMounts).toHaveLength(1);
    const rolledBackNewId = rolledBackProfile.authorizedMounts[0]!.id;
    expect(rolledBackNewId).not.toBe(originalMountId);

    // Retry Save #2 directly inside the STILL-OPEN modal -> persistedMountsRef removes rolledBackNewId cleanly!
    fireEvent.click(within(dialog).getByRole('button', { name: /保存修改/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(removeMountSpy).toHaveBeenLastCalledWith(prof.id, rolledBackNewId);
    const afterRetryProfile = (await baseApi.listProfiles()).find((p) => p.id === prof.id)!;
    expect(afterRetryProfile.authorizedMounts.map((m) => m.hostPath)).toEqual([
      '/workspace-host/bad-second-app',
    ]);

    // 3. AccountPoolView displays 0% (not 98%) for expired 5h quota window
    fireEvent.click(screen.getByRole('button', { name: /账号池与调度/i }));
    const accountsRegion = await screen.findByRole('region', { name: 'Claude Account Pool' });
    expect(within(accountsRegion).getByText('0%')).toBeTruthy();
    expect(within(accountsRegion).queryByText('98%')).toBeNull();

    // 4. ProxyPoolView quick-importing an already-stored vault-backed node reports Added 0 (not false Added 1)
    fireEvent.click(screen.getByRole('button', { name: /代理与链路/i }));
    const pasteInput = await screen.findByLabelText('批量粘贴代理 IP');
    fireEvent.change(pasteInput, {
      target: { value: '198.51.100.10:6224:u1:SecretPass1' },
    });
    // Because getProxiesState() exposes dedupKey, ProxyPoolView already recognizes it as a duplicate or adds 0!
    expect(screen.getByText('重复 1 条')).toBeTruthy();
  });

  it('updates Guest Alias live as user types /Users/dev/alpha (never stuck on project), validates remote-vps fields, and syncs partial save mutations on Cancel', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Wave3B Modal Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Wave3B',
    });
    const prof = await baseApi.createProfile({
      name: 'Original-Modal-Name',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    const realAddMount = baseApi.addAuthorizedMount.bind(baseApi);
    let failSecondMountOnce = true;
    vi.spyOn(baseApi, 'addAuthorizedMount').mockImplementation(async (profileId, mount) => {
      if (mount.hostPath === '/tmp-symlink/canon-app') {
        return realAddMount(profileId, {
          ...mount,
          hostPath: '/private/tmp-symlink/canon-app',
        });
      }
      if (failSecondMountOnce && mount.hostPath === '/workspace-host/fail-mount') {
        failSecondMountOnce = false;
        throw new Error('Simulated mount failure after profile update');
      }
      return realAddMount(profileId, mount);
    });
    window.claudedeck = baseApi;

    render(<App />);
    await screen.findByText('Original-Modal-Name');

    // 1. Open New Profile modal and type '/' -> '/Users' -> '/Users/dev/alpha' character-by-character
    fireEvent.click(screen.getByRole('button', { name: /\+ 新建隔离环境/i }));
    const createDialog = screen.getByRole('dialog', { name: /新建隔离环境/i });
    const mountPathInput = within(createDialog).getByLabelText(
      /宿主机项目路径/i,
    ) as HTMLInputElement;
    const aliasInput = within(createDialog).getByLabelText(/容器内别名/i) as HTMLInputElement;

    fireEvent.change(mountPathInput, { target: { value: '/' } });
    expect(aliasInput.value).toBe('');

    fireEvent.change(mountPathInput, { target: { value: 'C:\\' } });
    expect(aliasInput.value).toBe('');

    fireEvent.change(mountPathInput, { target: { value: '/Users' } });
    expect(aliasInput.value).toBe('Users');

    fireEvent.change(mountPathInput, { target: { value: '/Users/dev/alpha' } });
    expect(aliasInput.value).toBe('alpha');

    // Manual edit in Guest Alias locks custom value until cleared to ''
    fireEvent.change(aliasInput, { target: { value: 'custom-alpha' } });
    fireEvent.change(mountPathInput, { target: { value: '/Users/dev/beta' } });
    expect(aliasInput.value).toBe('custom-alpha');

    fireEvent.change(aliasInput, { target: { value: '' } });
    fireEvent.change(mountPathInput, { target: { value: '/Users/dev/gamma' } });
    expect(aliasInput.value).toBe('gamma');
    fireEvent.change(mountPathInput, { target: { value: '' } });
    expect(aliasInput.value).toBe('');

    // 2. Client-side remote-vps & name/group length validation
    fireEvent.change(within(createDialog).getByLabelText(/环境名称/i), {
      target: { value: 'X'.repeat(81) },
    });
    fireEvent.click(within(createDialog).getByRole('button', { name: /创建隔离环境/i }));
    expect(within(createDialog).getByRole('alert').textContent).toMatch(/80/);

    fireEvent.change(within(createDialog).getByLabelText(/环境名称/i), {
      target: { value: 'Valid-VPS-Profile' },
    });
    fireEvent.change(within(createDialog).getByLabelText(/隔离运行模式/i), {
      target: { value: 'remote-vps' },
    });
    fireEvent.change(within(createDialog).getByLabelText(/WSS 隧道地址/i), {
      target: { value: 'ws://insecure.example.com:8443' },
    });
    fireEvent.click(within(createDialog).getByRole('button', { name: /创建隔离环境/i }));
    expect(within(createDialog).getByRole('alert').textContent).toMatch(/wss:\/\//i);

    fireEvent.change(within(createDialog).getByLabelText(/WSS 隧道地址/i), {
      target: { value: 'wss://secure-vps.example.com:8443' },
    });
    fireEvent.change(within(createDialog).getByLabelText(/固定证书 SHA-256 指纹/i), {
      target: { value: 'not-64-hex' },
    });
    fireEvent.click(within(createDialog).getByRole('button', { name: /创建隔离环境/i }));
    expect(within(createDialog).getByRole('alert').textContent).toMatch(/64/);

    const colonHexPin = Array.from({ length: 32 }, () => 'AB').join(':');
    fireEvent.change(within(createDialog).getByLabelText(/固定证书 SHA-256 指纹/i), {
      target: { value: colonHexPin },
    });
    fireEvent.change(within(createDialog).getByLabelText(/Bearer 认证令牌/i), {
      target: { value: 'short' },
    });
    fireEvent.click(within(createDialog).getByRole('button', { name: /创建隔离环境/i }));
    expect(within(createDialog).getByRole('alert').textContent).toMatch(/8/);

    fireEvent.click(within(createDialog).getByRole('button', { name: /取消 \(Cancel\)/i }));

    const realRemoveMount = baseApi.removeAuthorizedMount.bind(baseApi);
    let failRollbackRemoveOnce = true;
    vi.spyOn(baseApi, 'removeAuthorizedMount').mockImplementation(async (profileId, mountId) => {
      if (failRollbackRemoveOnce) {
        failRollbackRemoveOnce = false;
        throw new Error('Simulated rollback remove failure leaving canonicalized mount persisted');
      }
      return realRemoveMount(profileId, mountId);
    });

    // 3. Partial save desync + symlink canonicalization retry:
    //    updateProfile succeeds + mount #1 canonicalizes '/tmp-symlink/canon-app' -> '/private/tmp-symlink/canon-app',
    //    mount #2 fails, rollback remove fails -> syncDraftMountIds matches by guestAlias so retry doesn't hit Duplicate guest alias,
    //    AND clicking Cancel beforehand syncs parent App state via onProfileMutated!
    fireEvent.click(screen.getByRole('button', { name: /编辑 \(Edit\)/i }));
    const editDialog = screen.getByRole('dialog', { name: /编辑隔离环境 · Original-Modal-Name/i });
    fireEvent.change(within(editDialog).getByLabelText(/环境名称/i), {
      target: { value: 'Renamed-Before-Mount-Err' },
    });
    fireEvent.change(within(editDialog).getByLabelText(/宿主机项目路径/i), {
      target: { value: '/tmp-symlink/canon-app' },
    });
    fireEvent.click(within(editDialog).getByRole('button', { name: /添加挂载 \(Add Mount\)/i }));
    fireEvent.change(within(editDialog).getByLabelText(/宿主机项目路径/i), {
      target: { value: '/workspace-host/fail-mount' },
    });
    fireEvent.click(within(editDialog).getByRole('button', { name: /添加挂载 \(Add Mount\)/i }));
    fireEvent.click(within(editDialog).getByRole('button', { name: /保存修改/i }));

    await waitFor(() => {
      expect(within(editDialog).getByRole('alert').textContent).toContain(
        'Simulated mount failure after profile update',
      );
      // syncDraftMountIds updated draft hostPath from '/tmp-symlink/canon-app' to '/private/tmp-symlink/canon-app'
      expect(within(editDialog).getByText('/private/tmp-symlink/canon-app')).toBeTruthy();
    });

    // Retry Save directly -> canon-app is NOT re-added (no Duplicate guest alias!), only fail-mount is added!
    fireEvent.click(within(editDialog).getByRole('button', { name: /保存修改/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    const afterRetry = (await baseApi.listProfiles()).find((p) => p.id === prof.id)!;
    expect(afterRetry.authorizedMounts.map((m) => m.hostPath)).toEqual([
      '/private/tmp-symlink/canon-app',
      '/workspace-host/fail-mount',
    ]);

    // Also verify Cancel after partial save error never leaves App displaying stale profile name
    failSecondMountOnce = true;
    fireEvent.click(screen.getByRole('button', { name: /编辑 \(Edit\)/i }));
    const editDialogCancel = screen.getByRole('dialog', {
      name: /编辑隔离环境 · Renamed-Before-Mount-Err/i,
    });
    fireEvent.change(within(editDialogCancel).getByLabelText(/环境名称/i), {
      target: { value: 'Synced-On-Cancel-Name' },
    });
    fireEvent.click(within(editDialogCancel).getByRole('button', { name: /Remove mount fail-mount/i }));
    fireEvent.change(within(editDialogCancel).getByLabelText(/宿主机项目路径/i), {
      target: { value: '/workspace-host/fail-mount' },
    });
    fireEvent.click(within(editDialogCancel).getByRole('button', { name: /添加挂载 \(Add Mount\)/i }));
    fireEvent.click(within(editDialogCancel).getByRole('button', { name: /保存修改/i }));

    await waitFor(() => {
      expect(within(editDialogCancel).getByRole('alert').textContent).toContain(
        'Simulated mount failure after profile update',
      );
    });

    fireEvent.click(within(editDialogCancel).getByRole('button', { name: /取消 \(Cancel\)/i }));
    await waitFor(() => {
      expect(screen.getByText('Synced-On-Cancel-Name')).toBeTruthy();
      expect(screen.queryByText('Renamed-Before-Mount-Err')).toBeNull();
    });

    // 4. activeSessionCount > 0 security lock in ProfileFormModal
    await baseApi.updateClaudeAccountMeta({
      profileId: prof.id,
      activeSessionCount: 2,
    });

    fireEvent.click(screen.getByRole('button', { name: /编辑 \(Edit\)/i }));
    const lockedDialog = await screen.findByRole('dialog', {
      name: /编辑隔离环境 · Synced-On-Cancel-Name/i,
    });
    await waitFor(() => {
      expect(within(lockedDialog).getByTestId('running-profile-lock-hint')).toBeTruthy();
      expect(
        (within(lockedDialog).getByLabelText(/隔离运行模式/i) as HTMLSelectElement).disabled,
      ).toBe(true);
    });
    fireEvent.click(within(lockedDialog).getByRole('button', { name: /取消 \(Cancel\)/i }));
  });

  it('renders Chain Hop badge instead of Timeout for non-entry hops, clears Manual Proxy secrets on Cancel, rejects port 99999, and handles all-duplicate Quick Import', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const addManualSpy = vi.spyOn(baseApi, 'addManualProxy');
    const nowIso = new Date().toISOString();
    const initialProxies: ProxiesStateSnapshot = {
      sources: [
        {
          id: 'src_chain_hop',
          name: 'Chain Pool',
          kind: 'uri-list',
          nodeCount: 2,
          secretRefId: null,
          autoRefreshMinutes: 0,
          lastRefreshError: null,
          subscriptionQuota: null,
          updatedAt: nowIso,
        },
      ],
      nodes: [
        {
          id: 'n_chain_exit',
          name: 'US-Exit-Chain-Hop',
          sourceId: 'src_chain_hop',
          protocol: 'socks5',
          server: '198.51.100.88',
          port: 1080,
          tls: false,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'socks5' },
          dedupKey: buildAutoProxyDedupKeyFromRaw('socks5', '198.51.100.88', 1080),
          secretRefId: null,
          latencyMs: null,
          lastError: 'Skipped direct TCP probe (non-entry hop in proxy chain)',
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'n_real_timeout',
          name: 'DE-Dead-Relay',
          sourceId: 'src_chain_hop',
          protocol: 'vless',
          server: '203.0.113.99',
          port: 443,
          tls: true,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'vless' },
          secretRefId: null,
          latencyMs: null,
          lastError: 'ETIMEDOUT after 4000ms',
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
      ],
      chains: [],
      mihomoRunning: false,
      mihomoBinaryPath: null,
    };

    function buildAutoProxyDedupKeyFromRaw(proto: 'socks5', server: string, port: number): string {
      return `${proto}://${server}:${port}`;
    }

    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      importProxyContent: vi.fn(async () => initialProxies),
    };

    render(
      <LocaleProvider>
        <ProxyPoolView
          proxiesState={initialProxies}
          api={customApi}
          onProxiesUpdated={vi.fn()}
        />
      </LocaleProvider>,
    );

    // 1. Non-entry chain-hop node renders neutral '防关联跳过' badge (not red '超时'), with title={lastError}
    const chainHopBadgeZh = screen.getByText('防关联跳过');
    expect(chainHopBadgeZh.className).toContain('badge--cyan');
    expect(chainHopBadgeZh.className).not.toContain('badge--err');
    expect(chainHopBadgeZh.getAttribute('title')).toContain('Skipped direct TCP probe');

    const timeoutBadgeZh = screen.getByText('超时');
    expect(timeoutBadgeZh.className).toContain('badge--err');
    expect(timeoutBadgeZh.getAttribute('title')).toBe('ETIMEDOUT after 4000ms');

    // Flip to EN -> 'Chain Hop' and 'Timeout'
    act(() => {
      window.dispatchEvent(
        new StorageEvent('storage', { key: 'claudedeck:ui-lang', newValue: 'en' }),
      );
    });
    expect(screen.getByText('Chain Hop')).toBeTruthy();
    expect(screen.getByText('Timeout')).toBeTruthy();

    // Flip back to ZH
    act(() => {
      window.dispatchEvent(
        new StorageEvent('storage', { key: 'claudedeck:ui-lang', newValue: 'zh' }),
      );
    });

    // 2. Manual Proxy modal rejects port 99999 and clears password/SSH key on Cancel
    fireEvent.click(screen.getByRole('button', { name: /手动节点 \(Manual Proxy\)/i }));
    const manualDialog = screen.getByRole('dialog', { name: /添加手动代理节点/i });

    fireEvent.change(within(manualDialog).getByLabelText(/节点名称/i), {
      target: { value: 'Bad-Port-Node' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/协议类型/i), {
      target: { value: 'ssh' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/服务器地址/i), {
      target: { value: '198.51.100.77' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/端口/i), {
      target: { value: '99999' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/密码/i), {
      target: { value: 'ManualSecretPass777' },
    });
    fireEvent.change(within(manualDialog).getByLabelText(/SSH 私钥 PEM/i), {
      target: { value: '-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-pem\n-----END OPENSSH PRIVATE KEY-----' },
    });

    fireEvent.click(within(manualDialog).getByRole('button', { name: /保存节点 \(Add Node\)/i }));
    expect(within(manualDialog).getByRole('alert').textContent).toMatch(/65535/);
    expect(addManualSpy).not.toHaveBeenCalled();

    // Click Cancel -> closes modal and wipes password, PEM, and port state
    fireEvent.click(within(manualDialog).getByRole('button', { name: /取消 \(Cancel\)/i }));
    expect(document.body.innerHTML).not.toContain('ManualSecretPass777');
    expect(document.body.innerHTML).not.toContain('secret-pem');

    // Re-open Manual Proxy modal -> confirm password & server are empty and port reset to '1080'
    fireEvent.click(screen.getByRole('button', { name: /手动节点 \(Manual Proxy\)/i }));
    const reopenedDialog = screen.getByRole('dialog', { name: /添加手动代理节点/i });
    expect((within(reopenedDialog).getByLabelText(/密码/i) as HTMLInputElement).value).toBe('');
    expect((within(reopenedDialog).getByLabelText(/端口/i) as HTMLInputElement).value).toBe('1080');
    fireEvent.click(within(reopenedDialog).getByRole('button', { name: /取消 \(Cancel\)/i }));

    // 3. Chain Studio rejects duplicate hop self-loops client-side
    const hop1 = screen.getByLabelText(/第 1 跳：中转入口/i) as HTMLSelectElement;
    const hop2 = screen.getByLabelText(/第 2 跳：落地出口/i) as HTMLSelectElement;
    fireEvent.change(screen.getByLabelText(/链路名称/i), {
      target: { value: 'Self-Loop-Chain' },
    });
    fireEvent.change(hop1, { target: { value: 'n_chain_exit' } });
    fireEvent.change(hop2, { target: { value: 'n_chain_exit' } });
    fireEvent.click(screen.getByRole('button', { name: /合成链路 \(Save Chain\)/i }));
    expect(screen.getByRole('alert').textContent).toMatch(/重复选择同一个节点|self-loop/i);

    // 4. Quick Import with 0 newly added nodes shows duplicate-skipped warning notice
    const pasteInput = screen.getByLabelText('批量粘贴代理 IP');
    fireEvent.change(pasteInput, {
      target: { value: '198.51.100.200:1080:u:p' },
    });
    fireEvent.click(screen.getByRole('button', { name: '添加到代理池 (1)' }));
    await waitFor(() => {
      const statusBanner = screen.getByTestId('proxy-pool-status');
      expect(statusBanner.className).toContain('alert--warn');
      expect(statusBanner.textContent).toContain('未新增节点（全部为重复代理，已自动跳过）。');
    });
  });

  it('preserves AccountPoolView dispatch winner across background refreshes, flags country mismatch & lastError as unverified, and localizes transitional statuses', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Account Refresh Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
        'socks5://u:p@sg-relay.isp.example.net:1080#SG-Exit',
      ].join('\n'),
    });

    const winnerProf = await baseApi.createProfile({
      name: 'Persistent-Winner-Account',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const mismatchProf = await baseApi.createProfile({
      name: 'Mismatch-SG-Account',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#f59e0b',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[1]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [],
    });

    await baseApi.verifyProfileEgress(winnerProf.id);
    await baseApi.verifyProfileEgress(mismatchProf.id);
    await baseApi.updateClaudeAccountMeta({
      profileId: winnerProf.id,
      desktopAuthorized: true,
      autoDispatch: true,
      fiveHourUsagePercent: 18,
      sevenDayUsagePercent: 10,
      priority: 5,
    });

    const loaded = await baseApi.listProfiles();
    // Simulate country mismatch + transitional 'verifying_egress' status on 2nd profile
    const withMismatchAndTransitional = loaded.map((p) =>
      p.id === mismatchProf.id
        ? {
            ...p,
            status: 'verifying_egress' as const,
            proxy: { ...p.proxy, expectedCountryCode: 'US' },
          }
        : p,
    );

    const onVerifySpy = vi.fn();
    const { rerender } = render(
      <LocaleProvider>
        <AccountPoolView
          profiles={withMismatchAndTransitional}
          busyProfileIds={new Set()}
          api={baseApi}
          onProfilesChanged={vi.fn()}
          onOpenIsolatedWindow={vi.fn()}
          onOpenWorkbench={vi.fn()}
          onVerifyEgress={onVerifySpy}
        />
      </LocaleProvider>,
    );

    // 1. Only winnerProf counts as verified (1/2); mismatchProf shows country mismatch badge, localized status, and Verify IP button!
    expect(screen.getByText('已验出口 1/2')).toBeTruthy();
    expect(screen.getByText('核验出口中')).toBeTruthy();
    expect(screen.getByText(/国家不匹配 \(SG ≠ US\)/)).toBeTruthy();
    const verifyBtns = screen.getAllByRole('button', { name: /测出口/i });
    expect(verifyBtns).toHaveLength(1);
    fireEvent.click(verifyBtns[0]!);
    expect(onVerifySpy).toHaveBeenCalledWith(mismatchProf.id);

    // 2. Dispatch winner -> winner card appears
    fireEvent.click(screen.getByRole('button', { name: /智能分配下一可用账号/i }));
    const winnerCard = await screen.findByTestId('dispatch-winner-card');
    expect(winnerCard.textContent).toContain('Persistent-Winner-Account');

    // 3. Background refresh updates profiles array reference (e.g. quota tick) -> dispatch winner MUST stay visible!
    const refreshedProfiles = withMismatchAndTransitional.map((p) =>
      p.id === winnerProf.id
        ? {
            ...p,
            claudeAccount: { ...p.claudeAccount, fiveHourUsagePercent: 22 },
          }
        : p,
    );
    rerender(
      <LocaleProvider>
        <AccountPoolView
          profiles={refreshedProfiles}
          busyProfileIds={new Set()}
          api={baseApi}
          onProfilesChanged={vi.fn()}
          onOpenIsolatedWindow={vi.fn()}
          onOpenWorkbench={vi.fn()}
          onVerifyEgress={onVerifySpy}
        />
      </LocaleProvider>,
    );
    expect(screen.getByTestId('dispatch-winner-card').textContent).toContain(
      'Persistent-Winner-Account',
    );
  });

  it('supports selecting preset and custom screen resolution + HiDPI scale on both Create and Edit in ProfileFormModal', async () => {
    render(<App />);

    await waitFor(() => {
      expect(screen.getAllByRole('button', { name: /新建隔离环境/i }).length).toBeGreaterThan(0);
    });

    fireEvent.click(screen.getAllByRole('button', { name: /新建隔离环境/i })[0]!);
    const createDialog = await screen.findByRole('dialog');

    fireEvent.change(within(createDialog).getByLabelText(/环境名称/i), {
      target: { value: 'Custom-Res-Profile' },
    });

    const presetSelect = within(createDialog).getByLabelText(/屏幕分辨率与缩放比例/i);
    fireEvent.change(presetSelect, { target: { value: 'custom' } });

    const widthInput = within(createDialog).getByLabelText(/屏幕宽度/i);
    const heightInput = within(createDialog).getByLabelText(/屏幕高度/i);
    const scaleSelect = within(createDialog).getByLabelText(/界面缩放倍率/i);

    fireEvent.change(widthInput, { target: { value: '2240' } });
    fireEvent.change(heightInput, { target: { value: '1260' } });
    fireEvent.change(scaleSelect, { target: { value: '2' } });

    fireEvent.click(within(createDialog).getByRole('button', { name: /创建隔离环境/i }));

    await waitFor(() => {
      expect(screen.getByText('2240×1260 · 2x')).toBeTruthy();
    });

    // Edit the created profile and switch to 1920x1080 @ 1x preset
    const row = screen.getByText('Custom-Res-Profile').closest('tr')!;
    fireEvent.click(within(row).getByRole('button', { name: /编辑/i }));
    const editDialog = await screen.findByRole('dialog');
    const editPresetSelect = within(editDialog).getByLabelText(/屏幕分辨率与缩放比例/i);
    fireEvent.change(editPresetSelect, { target: { value: '1920x1080@1' } });
    fireEvent.click(within(editDialog).getByRole('button', { name: /保存修改/i }));

    await waitFor(() => {
      expect(screen.getByText('1920×1080 · 1x')).toBeTruthy();
    });
  });

  it('scans and prunes selected caches in SecurityGuardrailsView Storage & Cache Hygiene panel while preserving cookies & vault', async () => {
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /安全基线说明/i }));

    const hygieneCard = await screen.findByTestId('storage-hygiene-card');
    expect(hygieneCard.className).toContain('surface-card');
    expect(within(hygieneCard).getByTestId('storage-safety-badge').textContent).toContain(
      '保留已登录 Cookie、LocalStorage 与加密凭据库',
    );

    // Wait for initial storage scan to populate all 6 breakdown categories
    await waitFor(() => {
      expect(within(hygieneCard).getByTestId('storage-category-app-bundle')).toBeTruthy();
      expect(within(hygieneCard).getByTestId('storage-category-user-data')).toBeTruthy();
      expect(within(hygieneCard).getByTestId('storage-category-electron-cache')).toBeTruthy();
      expect(within(hygieneCard).getByTestId('storage-category-mihomo-cache')).toBeTruthy();
      expect(within(hygieneCard).getByTestId('storage-category-lima-cache')).toBeTruthy();
      expect(within(hygieneCard).getByTestId('storage-category-vm-disk')).toBeTruthy();
    });

    expect(within(hygieneCard).getByTestId('storage-total-logical').textContent).toMatch(/GB/);
    expect(within(hygieneCard).getByTestId('storage-vm-status').textContent).toContain('VM:');
    const beforeReclaimable =
      within(hygieneCard).getByTestId('storage-total-reclaimable').textContent;
    expect(beforeReclaimable).not.toBe('0 B');

    // Uncheck guestVmCaches so only the other 3 selected cache groups are pruned first
    const guestCacheCheckbox = within(hygieneCard).getByLabelText(/guestVmCaches/i) as HTMLInputElement;
    expect(guestCacheCheckbox.checked).toBe(true);
    fireEvent.click(guestCacheCheckbox);
    expect(guestCacheCheckbox.checked).toBe(false);

    fireEvent.click(within(hygieneCard).getByRole('button', { name: /一键清理缓存/i }));

    const pruneAlert = await within(hygieneCard).findByTestId('storage-prune-result');
    expect(pruneAlert.textContent).toMatch(/缓存清理完成/);

    // Re-scan button refreshes diagnostics cleanly
    fireEvent.click(within(hygieneCard).getByRole('button', { name: /扫描占用/i }));
    await waitFor(() => {
      expect(within(hygieneCard).getByTestId('storage-total-reclaimable').textContent).toBe(
        '280.0 MB',
      );
    });
  });

  it('supports profile notes + search clear, delete confirmation modal, batch proxy rebind + batch move group + batch delete, 200-row proxy cap, and workbench copy/parent buttons', async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    stubNavigatorClipboard(writeTextMock);

    render(<App />);

    // Seed demo pool + first profile
    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await waitFor(() => {
      expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();
    });

    // Create a second profile with operator notes
    fireEvent.click(screen.getByRole('button', { name: /新建隔离环境/i }));
    const createModal = await screen.findByRole('dialog');
    fireEvent.change(within(createModal).getByLabelText(/环境名称/i), {
      target: { value: 'Claude-Notes-Alpha' },
    });
    const notesTextarea = within(createModal).getByLabelText(/备注/i) as HTMLTextAreaElement;
    expect(notesTextarea.maxLength).toBe(1000);
    fireEvent.change(notesTextarea, {
      target: { value: 'VIP residential account for billing-team-west' },
    });
    fireEvent.click(within(createModal).getByRole('button', { name: /创建隔离环境/i }));

    const profilesRegion = screen.getByRole('region', { name: 'Isolated Claude Profiles' });
    await waitFor(() => {
      expect(within(profilesRegion).getByText('Claude-Notes-Alpha')).toBeTruthy();
      expect(within(profilesRegion).getByText(/billing-team-west/)).toBeTruthy();
    });

    // Filter by note keyword and clear with the × button
    const searchInput = screen.getByLabelText('Search isolated profiles') as HTMLInputElement;
    fireEvent.change(searchInput, { target: { value: 'billing-team-west' } });
    expect(screen.getByText('Claude-Notes-Alpha')).toBeTruthy();
    expect(screen.queryByText('Claude-US-Residential-01')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /清除搜索/i }));
    expect(searchInput.value).toBe('');
    expect(screen.getByText('Claude-US-Residential-01')).toBeTruthy();

    // Batch select both stopped profiles -> Batch Bind Proxy & Batch Move Group
    fireEvent.click(screen.getByLabelText('Select all visible profiles'));
    const batchBar = await screen.findByRole('region', { name: 'Batch Profile Actions' });
    expect(batchBar.className).toContain('batch-action-bar');

    fireEvent.click(within(batchBar).getByRole('button', { name: /批量改绑代理/i }));
    const batchProxyDialog = await screen.findByRole('dialog', { name: /批量改绑代理/i });
    const targetSelect = within(batchProxyDialog).getByLabelText(/目标代理节点/i) as HTMLSelectElement;
    fireEvent.change(targetSelect, { target: { value: targetSelect.options[2]!.value } });
    fireEvent.click(within(batchProxyDialog).getByRole('button', { name: /确认批量改绑/i }));

    await waitFor(() => {
      expect(screen.getByTestId('app-notice-banner').textContent).toMatch(/批量改绑代理完成/);
    });

    fireEvent.click(within(batchBar).getByRole('button', { name: /批量移动分组/i }));
    const batchGroupDialog = await screen.findByRole('dialog', { name: /批量移动分组/i });
    fireEvent.change(within(batchGroupDialog).getByLabelText(/目标分组名称/i), {
      target: { value: 'Enterprise-Fleet' },
    });
    fireEvent.click(within(batchGroupDialog).getByRole('button', { name: /确认移动分组/i }));

    await waitFor(() => {
      expect(screen.getAllByText('Enterprise-Fleet').length).toBeGreaterThanOrEqual(2);
    });

    // Single-profile Delete opens confirmation ModalDialog: Cancel keeps profile, Confirm deletes it
    const notesRow = screen.getByText('Claude-Notes-Alpha').closest('tr')!;
    fireEvent.click(within(notesRow).getByRole('button', { name: /^删除/i }));
    const confirmDialog1 = await screen.findByRole('dialog', {
      name: /确认删除隔离环境 · Claude-Notes-Alpha/i,
    });
    fireEvent.click(within(confirmDialog1).getByRole('button', { name: /取消/i }));
    expect(screen.getByText('Claude-Notes-Alpha')).toBeTruthy();

    fireEvent.click(within(notesRow).getByRole('button', { name: /^删除/i }));
    const confirmDialog2 = await screen.findByRole('dialog', {
      name: /确认删除隔离环境 · Claude-Notes-Alpha/i,
    });
    fireEvent.click(within(confirmDialog2).getByTestId('confirm-delete-profile-btn'));
    await waitFor(() => {
      expect(screen.queryByText('Claude-Notes-Alpha')).toBeNull();
    });

    // ProxyPoolView: pasting 210 lines caps preview table to 200 rows with "展开全部 210 条"
    fireEvent.click(screen.getByRole('button', { name: /代理与链路/i }));
    const pasteTextarea = await screen.findByLabelText('批量粘贴代理 IP');
    const manyLines = Array.from(
      { length: 210 },
      (_, idx) => `198.51.100.${(idx % 200) + 1}:${10000 + idx}:user${idx}:pass${idx}`,
    ).join('\n');
    fireEvent.change(pasteTextarea, { target: { value: manyLines } });

    const previewRegion = await screen.findByRole('region', { name: '自动识别代理预览' });
    await waitFor(() => {
      expect(previewRegion.querySelectorAll('tbody tr')).toHaveLength(200);
    });
    fireEvent.click(within(previewRegion).getByRole('button', { name: /展开全部 210 条/i }));
    expect(previewRegion.querySelectorAll('tbody tr')).toHaveLength(210);

    // Verify ActiveWorkbenchView 1-click Copy launch command & Up (..) directory navigation
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const list = await api.listProfiles();
    const prof = list[0]!;
    await api.addAuthorizedMount(prof.id, {
      hostPath: '/Users/dev/work/demo-pkg',
      guestAlias: 'demo-pkg',
      readOnly: true,
    });

    fireEvent.click(screen.getByRole('button', { name: /环境管理/i }));
    const profRow = (await screen.findByText('Claude-US-Residential-01')).closest('tr')!;
    fireEvent.click(within(profRow).getByRole('button', { name: /启动/i }));

    fireEvent.click(await screen.findByTestId('workbench-nav-claude-code'));
    const copyLaunchBtn = await screen.findByTestId('copy-claude-code-cmd-btn');
    fireEvent.click(copyLaunchBtn);
    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalled();
    });

    fireEvent.click(screen.getByTestId('workbench-nav-overview'));
    fireEvent.click(await screen.findByRole('button', { name: /\/workspace\/projects\/demo-pkg/i }));
    fireEvent.click(await screen.findByRole('button', { name: /src/i }));
    const upBtn = await screen.findByTestId('explorer-parent-dir-btn');
    expect(upBtn.textContent).toContain('返回上级 (..)');
    fireEvent.click(upBtn);
    await waitFor(() => {
      expect(screen.queryByTestId('explorer-parent-dir-btn')).toBeNull();
      expect(screen.getByRole('button', { name: /README\.md/i })).toBeTruthy();
    });

    // Verify formatBridgeErrorMessage strips Electron IPC remote method wrapper & bounds multi-line script dumps
    const wrappedIpcErr = new Error(
      "Error invoking remote method 'claudedeck:runtime:stop': Error: Lima command failed (limactl shell --workdir / claudedeck-base): instance `claudedeck-base` is stopped\n" +
        'x'.repeat(500),
    );
    const formatted = formatBridgeErrorMessage(wrappedIpcErr);
    expect(formatted.startsWith("Error invoking remote method")).toBe(false);
    expect(formatted.startsWith('Error:')).toBe(false);
    expect(formatted).toContain('Lima command failed');
    expect(formatted.length).toBeLessThanOrEqual(360);

    // Verify packaged Electron bridge clipboard path bypasses Web Clipboard permission denial
    const nativeClipMock = vi.fn().mockResolvedValue(undefined);
    stubNavigatorClipboard(
      vi.fn().mockRejectedValue(
        new Error("Failed to execute 'writeText' on 'Clipboard': Write permission denied."),
      ),
    );
    (window as unknown as { claudedeck?: unknown }).claudedeck = {
      writeClipboardText: nativeClipMock,
    };
    try {
      await copyConsoleTextToClipboard('LIMA_HOME=/tmp/lima limactl shell claudedeck-base');
      expect(nativeClipMock).toHaveBeenCalledWith(
        'LIMA_HOME=/tmp/lima limactl shell claudedeck-base',
      );
    } finally {
      delete (window as unknown as { claudedeck?: unknown }).claudedeck;
    }
  });

  it('supports v0.1.5 1-click Open in Terminal, Workbench TranslationDrawer zh->en preview, Jailed Explorer filter/copy, and translator-companion route', async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    stubNavigatorClipboard(writeTextMock);

    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const openHostTerminalSpy = vi.spyOn(api, 'openHostTerminal');

    const proxies = await api.importProxyContent({
      sourceName: 'v0.1.5 Workbench Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
    });
    const prof = await api.createProfile({
      name: 'Claude-v015-Workbench',
      group: 'Prod',
      tags: ['v0.1.5'],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-vm',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [
        {
          hostPath: '/workspace-host/acme-v015',
          guestAlias: 'acme-v015',
          readOnly: true,
        },
      ],
    });
    await api.startProfileRuntime(prof.id);

    const { unmount } = render(<App />);

    // 1. ProfilesView renders compact 1-click 终端 (Open CLI) button for running local-vm profile
    const openCliBtn = await screen.findByTestId(`open-cli-btn-${prof.id}`);
    fireEvent.click(openCliBtn);
    await waitFor(() => {
      expect(openHostTerminalSpy).toHaveBeenCalledWith(prof.id);
      expect(screen.getByTestId('app-notice-banner').textContent).toContain(
        '已在宿主机终端启动 "Claude-v015-Workbench" 的净室 Claude Code 会话',
      );
    });

    // 2. Enter Workbench -> switch to Overview -> toggle header 双向翻译助手 -> switch to Claude Code 终端 view
    fireEvent.click(screen.getByRole('button', { name: /隔离工作台/i }));
    fireEvent.click(await screen.findByTestId('workbench-nav-overview'));
    const headerToggleBtn = await screen.findByTestId('workbench-translation-toggle-btn');
    expect(headerToggleBtn.getAttribute('aria-pressed')).toBe('false');
    fireEvent.click(headerToggleBtn);
    expect(headerToggleBtn.getAttribute('aria-pressed')).toBe('true');
    expect((await screen.findByTestId('translation-surface-badge')).textContent).toContain(
      'claude.ai',
    );
    fireEvent.click(headerToggleBtn);
    expect(headerToggleBtn.getAttribute('aria-pressed')).toBe('false');

    // Switch to Claude Code 终端 view in Keep-Alive sidebar and open terminal translator drawer
    fireEvent.click(screen.getByTestId('workbench-nav-claude-code'));
    fireEvent.click(await screen.findByTestId('embedded-terminal-translator-btn'));
    expect(
      await screen.findByText(/交互式 TUI 保持零标准输出注入（保护 ANSI 光标与 diff 布局）/i),
    ).toBeTruthy();

    // 3. Click 在宿主机终端打开 -> shows green confirmation banner with redacted ~ path
    const openTermBtn = await screen.findByTestId('open-host-terminal-btn');
    fireEvent.click(openTermBtn);
    const termBanner = await screen.findByTestId('host-terminal-feedback');
    expect(termBanner.className).toContain('alert--ok');
    expect(termBanner.textContent).toContain('已在宿主机终端启动净室 Claude Code 会话');
    expect(termBanner.textContent).toContain('~/Library/Application Support/Claude-VM');

    // Also verify sanitized error when openHostTerminal fails with a host home path
    openHostTerminalSpy.mockRejectedValueOnce(
      new Error('Failed to chmod /Users/leakedhostuser/Library/secret/launch.command'),
    );
    fireEvent.click(openTermBtn);
    await waitFor(() => {
      const errBanner = screen.getByTestId('host-terminal-feedback');
      expect(errBanner.className).toContain('alert--error');
      expect(errBanner.textContent).not.toContain('leakedhostuser');
    });

    // 4. Test TranslationDrawer zh -> en preview flow preserving /workspace/projects/... and inline code
    const termTranslator = screen.getByTestId('embedded-terminal-translator-drawer');
    expect(within(termTranslator).getByTestId('translation-surface-badge').textContent).toContain(
      'Claude Code',
    );
    const composer = within(termTranslator).getByTestId(
      'translation-composer-input',
    ) as HTMLTextAreaElement;
    fireEvent.change(composer, {
      target: {
        value:
          '请检查 /workspace/projects/acme-v015/src/index.ts 并运行 `pnpm test` --bail',
      },
    });
    fireEvent.click(within(termTranslator).getByTestId('translation-zh-to-en-btn'));

    await waitFor(() => {
      expect(within(termTranslator).getByTestId('translation-staged-preview-banner')).toBeTruthy();
      expect(composer.value).toContain('/workspace/projects/acme-v015/src/index.ts');
      expect(composer.value).toContain('`pnpm test`');
      expect(composer.value).toContain('--bail');
      expect(composer.value).not.toContain('请检查');
      expect(
        within(termTranslator).getAllByTestId('translation-stream-card').length,
      ).toBeGreaterThanOrEqual(1);
    });

    // Second click sends or copies staged English prompt
    const copyBtn = within(termTranslator).queryByRole('button', { name: /复制/i });
    if (copyBtn) {
      fireEvent.click(copyBtn);
    } else {
      fireEvent.click(within(termTranslator).getByTestId('translation-zh-to-en-btn'));
    }
    await waitFor(() => {
      expect(composer.value === '' || writeTextMock.mock.calls.length > 0).toBe(true);
    });

    // Open Engine & Quota Settings modal from Workbench drawer
    fireEvent.click(within(termTranslator).getByTestId('translation-open-settings-btn'));
    const settingsDialog = await screen.findByRole('dialog', {
      name: /双向翻译引擎与额度设置/i,
    });
    fireEvent.click(within(settingsDialog).getByRole('button', { name: /取消/i }));

    // 5. Switch to Overview Jailed Project Explorer -> test filename quick-filter, Copy Guest Path, and Copy Content
    fireEvent.click(screen.getByTestId('workbench-nav-overview'));
    fireEvent.click(await screen.findByRole('button', { name: /\/workspace\/projects\/acme-v015/i }));
    await screen.findByRole('button', { name: /README\.md/i });

    const filterInput = screen.getByTestId('explorer-filter-input');
    fireEvent.change(filterInput, { target: { value: 'package' } });
    expect(screen.getByRole('button', { name: /package\.json/i })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /README\.md/i })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /package\.json/i }));
    await screen.findByText('/workspace/projects/acme-v015/package.json');

    writeTextMock.mockClear();
    fireEvent.click(screen.getByTestId('explorer-copy-guest-path-btn'));
    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalledWith('/workspace/projects/acme-v015/package.json');
    });

    writeTextMock.mockClear();
    fireEvent.click(screen.getByTestId('explorer-copy-file-content-btn'));
    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalledWith(expect.stringContaining('"acme-v015"'));
    });

    unmount();

    // 6. Verify ?view=translator-companion&profileId=<id> standalone route in App.tsx
    window.history.replaceState(
      {},
      '',
      `/?view=translator-companion&profileId=${encodeURIComponent(prof.id)}`,
    );
    try {
      render(<App />);
      await waitFor(() => {
        const companionShell = screen.getByTestId('translator-companion-shell');
        expect(within(companionShell).getByTestId('translation-drawer')).toBeTruthy();
        expect(within(companionShell).queryByTestId('translation-open-settings-btn')).toBeNull();
      });
    } finally {
      window.history.replaceState({}, '', '/');
    }
  });

  it('filters proxy nodes by health pills and retries only failed nodes in ProxyPoolView, and sorts accounts + formats reset countdown in AccountPoolView', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const nowIso = new Date().toISOString();

    const mixedProxies: ProxiesStateSnapshot = {
      sources: [
        {
          id: 'src_health_mix',
          name: 'Health Test Pool',
          kind: 'uri-list',
          nodeCount: 4,
          secretRefId: null,
          autoRefreshMinutes: 0,
          lastRefreshError: null,
          subscriptionQuota: null,
          updatedAt: nowIso,
        },
      ],
      nodes: [
        {
          id: 'node_ok_fast',
          name: 'US-Fast-Healthy',
          sourceId: 'src_health_mix',
          protocol: 'socks5',
          server: '198.51.100.11',
          port: 1080,
          tls: false,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'socks5' },
          secretRefId: null,
          latencyMs: 48,
          lastError: null,
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'node_err_timeout',
          name: 'JP-Timeout-Failed',
          sourceId: 'src_health_mix',
          protocol: 'vless',
          server: '198.51.100.22',
          port: 443,
          tls: true,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'vless' },
          secretRefId: null,
          latencyMs: null,
          lastError: 'ETIMEDOUT after 4000ms',
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'node_unprobed_new',
          name: 'SG-Unprobed-Fresh',
          sourceId: 'src_health_mix',
          protocol: 'trojan',
          server: '198.51.100.33',
          port: 443,
          tls: true,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'trojan' },
          secretRefId: null,
          latencyMs: null,
          lastError: null,
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
        {
          id: 'node_chain_hop_skip',
          name: 'UK-Chain-Hop-Skip',
          sourceId: 'src_health_mix',
          protocol: 'socks5',
          server: '198.51.100.44',
          port: 1080,
          tls: false,
          skipCertVerify: false,
          transport: 'tcp',
          outboundConfig: { type: 'socks5' },
          secretRefId: null,
          latencyMs: null,
          lastError: 'Skipped direct TCP probe (non-entry hop in proxy chain)',
          verifiedExitIp: null,
          verifiedCountryCode: null,
          verifiedTimezone: null,
        },
      ],
      chains: [],
      mihomoRunning: true,
      mihomoBinaryPath: null,
    };

    const probeSpy = vi.fn(async (_ids?: string[]) => mixedProxies);
    const onProxiesUpdatedSpy = vi.fn();

    const { unmount: unmountProxy } = render(
      <LocaleProvider>
        <ProxyPoolView
          proxiesState={mixedProxies}
          api={{ ...baseApi, probeNodesLatency: probeSpy }}
          onProxiesUpdated={onProxiesUpdatedSpy}
        />
      </LocaleProvider>,
    );

    const healthBar = screen.getByTestId('proxy-health-filter-bar');
    fireEvent.click(within(healthBar).getByRole('button', { name: /健康 \(<800ms\)/i }));
    expect(screen.getByText('US-Fast-Healthy')).toBeTruthy();
    expect(screen.queryByText('JP-Timeout-Failed')).toBeNull();
    expect(screen.queryByText('SG-Unprobed-Fresh')).toBeNull();

    fireEvent.click(within(healthBar).getByRole('button', { name: /异常\/超时/i }));
    expect(screen.getByText('JP-Timeout-Failed')).toBeTruthy();
    expect(screen.queryByText('US-Fast-Healthy')).toBeNull();
    expect(screen.queryByText('UK-Chain-Hop-Skip')).toBeNull();

    fireEvent.click(within(healthBar).getByRole('button', { name: /未测速/i }));
    expect(screen.getByText('SG-Unprobed-Fresh')).toBeTruthy();
    expect(screen.getByText('UK-Chain-Hop-Skip')).toBeTruthy();
    expect(screen.queryByText('JP-Timeout-Failed')).toBeNull();

    const retryFailedBtn = screen.getByTestId('retry-failed-nodes-btn');
    fireEvent.click(retryFailedBtn);
    await waitFor(() => {
      expect(probeSpy).toHaveBeenCalledWith(['node_err_timeout']);
    });

    unmountProxy();

    // AccountPoolView sorting + relative quotaResetAt countdown
    const p1 = await baseApi.createProfile({
      name: 'Acct-Heavy-Load',
      group: 'Pool',
      tags: [],
      notes: '',
      accentColor: '#ef4444',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });
    const p2 = await baseApi.createProfile({
      name: 'Acct-Light-Load',
      group: 'Pool',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });
    const p3 = await baseApi.createProfile({
      name: 'Acct-Reset-Soonest',
      group: 'Pool',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });

    const baseNow = Date.now();
    await baseApi.updateClaudeAccountMeta({
      profileId: p1.id,
      fiveHourUsagePercent: 85,
      sevenDayUsagePercent: 60,
      activeSessionCount: 3,
      priority: 50,
      quotaResetAt: new Date(baseNow + (2 * 60 + 30) * 60_000).toISOString(),
    });
    await baseApi.updateClaudeAccountMeta({
      profileId: p2.id,
      fiveHourUsagePercent: 10,
      sevenDayUsagePercent: 5,
      activeSessionCount: 0,
      priority: 10,
      quotaResetAt: null,
    });
    await baseApi.updateClaudeAccountMeta({
      profileId: p3.id,
      fiveHourUsagePercent: 50,
      sevenDayUsagePercent: 30,
      activeSessionCount: 1,
      priority: 30,
      quotaResetAt: new Date(baseNow + 45 * 60_000).toISOString(),
    });

    const accountProfiles = await baseApi.listProfiles();
    render(
      <LocaleProvider>
        <AccountPoolView
          profiles={accountProfiles}
          busyProfileIds={new Set()}
          api={baseApi}
          onProfilesChanged={vi.fn()}
          onOpenIsolatedWindow={vi.fn()}
          onOpenWorkbench={vi.fn()}
          onVerifyEgress={vi.fn()}
        />
      </LocaleProvider>,
    );

    // Verify human-friendly relative reset countdown badges
    expect(screen.getByTestId(`quota-reset-countdown-${p1.id}`).textContent).toMatch(
      /^2 小时 (?:29|30) 分后重置$/,
    );
    expect(screen.getByTestId(`quota-reset-countdown-${p3.id}`).textContent).toMatch(
      /^0 小时 (?:44|45) 分后重置$/,
    );
    expect(screen.queryByTestId(`quota-reset-countdown-${p2.id}`)).toBeNull();

    const getRowOrder = () => {
      const table = within(screen.getByRole('region', { name: 'Claude Account Pool' })).getByRole(
        'table',
      );
      return Array.from(table.querySelectorAll('tbody tr th[scope="row"]')).map((th) => {
        if (th.textContent?.includes('Acct-Heavy-Load')) return 'Acct-Heavy-Load';
        if (th.textContent?.includes('Acct-Light-Load')) return 'Acct-Light-Load';
        return 'Acct-Reset-Soonest';
      });
    };

    expect(getRowOrder()).toEqual([
      'Acct-Heavy-Load',
      'Acct-Light-Load',
      'Acct-Reset-Soonest',
    ]);

    const sortSelect = screen.getByTestId('account-sort-select');

    fireEvent.change(sortSelect, { target: { value: 'balanced-score' } });
    expect(getRowOrder()).toEqual([
      'Acct-Light-Load',
      'Acct-Reset-Soonest',
      'Acct-Heavy-Load',
    ]);

    fireEvent.change(sortSelect, { target: { value: 'remaining-5h' } });
    expect(getRowOrder()).toEqual([
      'Acct-Light-Load',
      'Acct-Reset-Soonest',
      'Acct-Heavy-Load',
    ]);

    fireEvent.change(sortSelect, { target: { value: 'reset-soonest' } });
    expect(getRowOrder()).toEqual([
      'Acct-Reset-Soonest',
      'Acct-Heavy-Load',
      'Acct-Light-Load',
    ]);
  });

  it('auto-opens OnboardingWizardModal on clean first launch with empty profiles, persists dismissal via Configure Later, and renders empty-open-onboarding-btn', async () => {
    window.localStorage.removeItem('claudedeck:onboarding-dismissed-v1');
    expect(window.localStorage.getItem('claudedeck:onboarding-dismissed-v1')).toBeNull();

    const { unmount } = render(<App />);

    // Auto-opens OnboardingWizardModal on first launch when profiles is empty & localStorage is clean
    const wizardDialog = await screen.findByRole('dialog', {
      name: /运行环境配置向导/i,
    });
    expect(wizardDialog).toBeTruthy();

    // Dismiss via "稍后自行配置" (Configure Later) -> persists 'claudedeck:onboarding-dismissed-v1' = '1'
    fireEvent.click(within(wizardDialog).getByRole('button', { name: /稍后自行配置/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(window.localStorage.getItem('claudedeck:onboarding-dismissed-v1')).toBe('1');

    // Empty state exposes empty-open-onboarding-btn
    const emptyGuideBtn = screen.getByTestId('empty-open-onboarding-btn');
    expect(emptyGuideBtn.textContent).toContain('运行环境配置向导');

    // Re-mounting App with empty profiles does NOT nag again once dismissed, while empty-open-onboarding-btn still opens wizard on demand
    unmount();
    render(<App />);
    const emptyGuideBtnAfterRemount = await screen.findByTestId('empty-open-onboarding-btn');
    expect(screen.queryByRole('dialog')).toBeNull();

    fireEvent.click(emptyGuideBtnAfterRemount);
    const manualDialog = await screen.findByRole('dialog', { name: /运行环境配置向导/i });
    expect(manualDialog).toBeTruthy();
  });

  it('opens OnboardingWizardModal anytime via sidebar-open-onboarding-btn even when profiles already exist', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const imported = await baseApi.importProxyContent({
      sourceName: 'Sidebar Guide Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Guide-Node',
    });
    await baseApi.createProfile({
      name: 'Existing-Ready-Profile',
      group: 'Production',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: imported.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    window.claudedeck = baseApi;

    render(<App />);

    await screen.findByText('Existing-Ready-Profile');
    expect(screen.queryByRole('dialog')).toBeNull();

    const sidebarBtn = screen.getByTestId('sidebar-open-onboarding-btn');
    expect(sidebarBtn.textContent).toContain('环境配置向导');
    expect(sidebarBtn.querySelector('.sidebar-onboarding-btn__icon-ok')).toBeTruthy();

    fireEvent.click(sidebarBtn);

    const wizardDialog = await screen.findByRole('dialog', { name: /运行环境配置向导/i });
    expect(wizardDialog).toBeTruthy();

    fireEvent.click(within(wizardDialog).getByRole('button', { name: /Close modal/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('installs official Mihomo core in 1 click via one-click-install-mihomo-btn in ProxyPoolView without manual SHA-256 entry', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const installSpy = vi.spyOn(baseApi, 'installMihomoBinary');
    const onUpdatedSpy = vi.fn();
    const emptyProxies: ProxiesStateSnapshot = {
      sources: [],
      nodes: [],
      chains: [],
      mihomoRunning: false,
      mihomoBinaryPath: null,
    };

    render(
      <LocaleProvider>
        <ProxyPoolView
          proxiesState={emptyProxies}
          api={baseApi}
          onProxiesUpdated={onUpdatedSpy}
        />
      </LocaleProvider>,
    );

    const oneClickBtn = await screen.findByTestId('one-click-install-mihomo-btn');
    expect(oneClickBtn.textContent).toContain('一键自动安装 Mihomo 内核 (v1.19.10 · 免填校验码)');

    fireEvent.click(oneClickBtn);

    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledTimes(1);
      expect(installSpy).toHaveBeenCalledWith({ usePinnedOfficialRelease: true });
      expect(onUpdatedSpy).toHaveBeenCalled();
      expect(screen.getByTestId('proxy-pool-status').textContent).toContain('Mihomo');
      expect(screen.getByTestId('one-click-install-mihomo-btn').textContent).toContain(
        '一键重装/更新官方 Mihomo (v1.19.10)',
      );
    });
  });

  it('checks app updates silently in Sidebar, opens SHA-256 verified update modal, and supports 1-click install + optional relaunch', async () => {
    // 1. Offline / rejected checkAppUpdates never displays an error banner or crashes App
    const offlineBaseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    window.claudedeck = {
      ...offlineBaseApi,
      checkAppUpdates: vi.fn().mockRejectedValue(new Error('Network offline')),
    };
    const { unmount: unmountOffline } = render(<App />);
    const offlineUpdateBtn = await screen.findByTestId('sidebar-check-updates-btn');
    expect(offlineUpdateBtn.textContent).toContain('检查更新');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByTestId('app-notice-banner').className).toContain('sr-only');
    unmountOffline();
    delete window.claudedeck;

    // 2. Normal update flow: silent mount check -> pill -> modal -> SHA-256 install -> relaunch
    resetMockBridgeForTesting();
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const checkSpy = vi.spyOn(baseApi, 'checkAppUpdates');
    const installSpy = vi.spyOn(baseApi, 'installAppUpdate');
    window.claudedeck = baseApi;

    render(<App />);

    const pill = await screen.findByTestId('sidebar-update-pill');
    expect(pill.textContent).toContain('新版本 v0.2.3');
    expect(checkSpy).toHaveBeenCalledWith({ forceRefresh: false });
    expect(screen.queryByRole('dialog')).toBeNull();

    fireEvent.click(screen.getByTestId('sidebar-check-updates-btn'));

    const updateDialog = await screen.findByRole('dialog', {
      name: /应用内安全更新/i,
    });
    expect(within(updateDialog).getByTestId('update-asset-name').textContent).toContain(
      'Claude-VM-0.2.3-arm64.dmg',
    );
    expect(within(updateDialog).getByTestId('update-expected-sha256').textContent).toMatch(
      /^[0-9a-f]{64}$/i,
    );
    expect(within(updateDialog).getByTestId('update-release-notes').textContent).toContain(
      'Clean-Room Session Handoff',
    );

    fireEvent.click(within(updateDialog).getByTestId('install-app-update-btn'));

    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledWith({
        expectedVersion: '0.2.3',
        relaunchAfterInstall: false,
      });
      expect(within(updateDialog).getByTestId('update-install-result').textContent).toContain(
        'v0.2.3',
      );
      expect(screen.queryByTestId('sidebar-update-pill')).toBeNull();
    });

    const relaunchBtn = within(updateDialog).getByTestId('relaunch-after-update-btn');
    fireEvent.click(relaunchBtn);

    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledWith({
        expectedVersion: '0.2.3',
        relaunchAfterInstall: true,
      });
    });
  });

  it('renders live telemetry badges, clears rate-limit cooldown, and executes 1-click Clean-Room Session Handoff in AccountPoolView', async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    stubNavigatorClipboard(writeTextMock);

    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const handoffSpy = vi.spyOn(baseApi, 'handoffAccountSession');
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Handoff Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
        'socks5://u:p@sg-relay.isp.example.net:1080#SG-Exit',
      ].join('\n'),
    });

    const pSaturated = await baseApi.createProfile({
      name: 'Claude-Primary-Saturated',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#ef4444',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [
        { hostPath: '/workspace-host/core-service', guestAlias: 'core-service', readOnly: false },
      ],
    });
    const pStandby = await baseApi.createProfile({
      name: 'Claude-Standby-Clean',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[1]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [],
    });

    const cooldownIso = new Date(Date.now() + 90 * 60_000).toISOString();
    await baseApi.updateClaudeAccountMeta({
      profileId: pSaturated.id,
      email: 'primary@example.com',
      plan: 'Max 5x',
      desktopAuthorized: true,
      autoDispatch: true,
      fiveHourUsagePercent: 96,
      sevenDayUsagePercent: 45,
      rateLimitedUntil: cooldownIso,
      telemetrySource: 'web-usage-api',
      lastTelemetryAt: new Date(Date.now() - 120_000).toISOString(),
    });
    await baseApi.updateClaudeAccountMeta({
      profileId: pStandby.id,
      email: 'standby@example.com',
      plan: 'Max 20x',
      desktopAuthorized: true,
      codeAuthorized: true,
      autoDispatch: true,
      priority: 10,
      fiveHourUsagePercent: 12,
      sevenDayUsagePercent: 8,
      telemetrySource: 'guest-credentials',
      lastTelemetryAt: new Date().toISOString(),
    });

    window.claudedeck = baseApi;
    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /账号池与调度/i }));

    // 1. Live telemetry badges & .cd-progress native progress bars
    const webBadge = await screen.findByTestId(`telemetry-source-badge-${pSaturated.id}`);
    expect(webBadge.textContent).toContain('实时自动感知 (Web)');
    expect(webBadge.textContent).toMatch(/分钟前|刚刚/);
    const vmBadge = screen.getByTestId(`telemetry-source-badge-${pStandby.id}`);
    expect(vmBadge.textContent).toContain('VM 自动同步');

    const progressBars = document.querySelectorAll('progress.cd-progress');
    expect(progressBars.length).toBeGreaterThanOrEqual(4);

    // 2. Cooldown badge & top non-blocking handoff callout banner
    expect(screen.getByTestId(`rate-limited-badge-${pSaturated.id}`).textContent).toMatch(
      /限流冷却至 \d{2}:\d{2}/,
    );
    const callout = screen.getByTestId('account-handoff-callout');
    expect(callout.textContent).toContain('Claude-Primary-Saturated');

    // 3. Open Clean-Room Session Handoff modal from callout -> execute -> copy staged prompt
    fireEvent.click(screen.getByTestId('callout-one-click-handoff-btn'));
    const handoffDialog = await screen.findByRole('dialog', {
      name: /纯净切号接力 · Claude-Primary-Saturated/i,
    });
    expect(within(handoffDialog).getByText(/绝不迁移 Cookie \/ Token \/ 设备指纹/)).toBeTruthy();

    fireEvent.change(
      within(handoffDialog).getByLabelText(/脱敏上下文摘要/i),
      { target: { value: 'Finished API schema; next wire tests in /workspace/projects/core-service' } },
    );
    fireEvent.click(within(handoffDialog).getByTestId('confirm-handoff-btn'));

    const resultCard = await within(handoffDialog).findByTestId('handoff-result-card');
    expect(handoffSpy).toHaveBeenCalledTimes(1);
    expect(resultCard.textContent).toContain('Claude-Standby-Clean');
    expect(resultCard.textContent).toContain('/workspace/projects/core-service');

    fireEvent.click(within(handoffDialog).getByTestId('copy-handoff-prompt-btn'));
    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalledWith(
        expect.stringContaining('/workspace/projects/core-service'),
      );
    });
    fireEvent.click(within(handoffDialog).getByRole('button', { name: /完成关闭/i }));

    // 4. Clear manual/active cooldown via 1-click inline button
    fireEvent.click(await screen.findByTestId(`clear-cooldown-btn-${pSaturated.id}`));
    await waitFor(() => {
      expect(screen.queryByTestId(`rate-limited-badge-${pSaturated.id}`)).toBeNull();
    });
  });

  it('renders Subscription-Userinfo traffic bars, auto-refresh schedule, preservedBindingsCount, verified geo badges, EgressDriftWatchdog alerts, and .cd-progress CSS rules', async () => {
    // 1. Verify Modern Web Guidance separate ::-webkit- and ::-moz- progress pseudo-element rules
    const fsMod = (await import('node:fs/promises' as string)) as {
      readFile: (path: string, encoding: string) => Promise<string>;
    };
    let stylesText: string;
    try {
      stylesText = await fsMod.readFile('src/renderer/styles.css', 'utf8');
    } catch {
      stylesText = await fsMod.readFile('apps/desktop/src/renderer/styles.css', 'utf8');
    }
    expect(stylesText).toMatch(/\.cd-progress\s*\{[^}]*appearance:\s*none;[^}]*overflow:\s*clip;/s);
    expect(stylesText).toContain('.cd-progress::-webkit-progress-bar');
    expect(stylesText).toContain('.cd-progress::-webkit-progress-value');
    expect(stylesText).toContain('.cd-progress::-moz-progress-bar');
    expect(stylesText).not.toMatch(/::-webkit-progress-[^{]*::-moz-progress-bar/);

    // 2. ProxyPoolView: Subscription-Userinfo quota bar, auto-refresh select, lastRefreshError, preservedBindingsCount & verified geo badge
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const updateSourceSpy = vi.spyOn(baseApi, 'updateProxySource');
    const subSnap = await baseApi.importProxyContent({
      sourceName: 'Enterprise Sub',
      kind: 'subscription-url',
      contentOrUrl: 'https://sub.enterprise.example.com/api/v1/subscribe',
      autoRefreshMinutes: 60,
    });
    const subSource = subSnap.sources[0]!;
    const subNode = subSnap.nodes[0]!;

    // Create two profiles sharing the same US exit node so refresh preserves binding AND watchdog detects concurrent fleet IP collision!
    const pAlpha = await baseApi.createProfile({
      name: 'Watchdog-Alpha',
      group: 'Ops',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: subNode.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const pBeta = await baseApi.createProfile({
      name: 'Watchdog-Beta',
      group: 'Ops',
      tags: [],
      notes: '',
      accentColor: '#f59e0b',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: subNode.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    await baseApi.startProfileRuntime(pAlpha.id);
    await baseApi.startProfileRuntime(pBeta.id);

    // Inject a transient lastRefreshError on initial snapshot to verify warning badge rendering
    const stateAfterVerify = await baseApi.getProxiesState();
    const withWarnSource: ProxiesStateSnapshot = {
      ...stateAfterVerify,
      sources: stateAfterVerify.sources.map((s) =>
        s.id === subSource.id ? { ...s, lastRefreshError: 'Upstream HTTP 502 on previous poll' } : s,
      ),
    };

    let currentProxies = withWarnSource;
    const { rerender, unmount: unmountProxy } = render(
      <LocaleProvider>
        <ProxyPoolView
          proxiesState={currentProxies}
          api={baseApi}
          onProxiesUpdated={(next) => {
            currentProxies = next;
          }}
        />
      </LocaleProvider>,
    );

    expect(screen.getByTestId(`source-quota-bar-${subSource.id}`).textContent).toMatch(
      /已用 .* GB \/ 总计 .* GB/,
    );
    expect(screen.getByTestId(`source-quota-bar-${subSource.id}`).textContent).toContain('到期');
    expect(screen.getByTestId(`source-refresh-error-${subSource.id}`).textContent).toContain(
      '刷新异常',
    );
    expect(screen.getByTestId(`node-verified-geo-${subNode.id}`).textContent).toContain(
      'US · America/Los_Angeles',
    );

    const autoRefreshSelect = screen.getByTestId(
      `source-autorefresh-select-${subSource.id}`,
    ) as HTMLSelectElement;
    expect(autoRefreshSelect.value).toBe('60');
    fireEvent.change(autoRefreshSelect, { target: { value: '360' } });

    await waitFor(() => {
      expect(updateSourceSpy).toHaveBeenCalledWith({
        sourceId: subSource.id,
        autoRefreshMinutes: 360,
      });
    });

    rerender(
      <LocaleProvider>
        <ProxyPoolView
          proxiesState={currentProxies}
          api={baseApi}
          onProxiesUpdated={(next) => {
            currentProxies = next;
          }}
        />
      </LocaleProvider>,
    );

    fireEvent.click(screen.getByRole('button', { name: /刷新订阅/i }));
    await waitFor(() => {
      expect(screen.getByTestId('proxy-pool-status').textContent).toContain('已保护绑定 1 项');
    });
    unmountProxy();

    // 3. SecurityGuardrailsView: EgressDriftWatchdog status, Probe Now severing colliding session, and Clear Alerts
    const profilesBeforeSweep = await baseApi.listProfiles();
    render(
      <LocaleProvider>
        <SecurityGuardrailsView
          profiles={profilesBeforeSweep}
          proxiesState={currentProxies}
          api={baseApi}
        />
      </LocaleProvider>,
    );

    const wdCard = await screen.findByTestId('egress-watchdog-card');
    await waitFor(() => {
      expect(within(wdCard).getByTestId('watchdog-status-pill').textContent).toContain(
        '巡检运行中',
      );
      expect(within(wdCard).getByTestId('watchdog-monitored-count').textContent).toBe('2');
    });

    fireEvent.click(within(wdCard).getByTestId('watchdog-probe-now-btn'));
    await waitFor(() => {
      expect(within(wdCard).getByTestId('watchdog-total-sweeps').textContent).toBe('1');
      expect(within(wdCard).getByTestId('watchdog-severed-count').textContent).toBe('1');
      expect(within(wdCard).getByText('并发同 IP 碰撞')).toBeTruthy();
      expect(within(wdCard).getByText('fleet-ip-collision')).toBeTruthy();
    });

    fireEvent.click(within(wdCard).getByTestId('watchdog-clear-alerts-btn'));
    await waitFor(() => {
      expect(within(wdCard).queryByText('fleet-ip-collision')).toBeNull();
      expect(within(wdCard).getByText(/当前零出口漂移/)).toBeTruthy();
    });
  });

  it('delivers Claude-Cage Keep-Alive Scoped Sidebar, unread redirect badge, Guest xdg-open & OAuth auto-navigation, EmbeddedBrowserView modal hide, and interactive EmbeddedTerminalView', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const manageBrowserSpy = vi.spyOn(baseApi, 'manageEmbeddedBrowser');
    const manageTermSpy = vi.spyOn(baseApi, 'manageGuestTerminal');
    window.claudedeck = baseApi;

    render(<App />);

    // 1. Empty 0-profile Workbench state -> button returns cleanly to Profiles
    fireEvent.click(await screen.findByRole('button', { name: /隔离工作台/i }));
    const emptyBackBtn = await screen.findByTestId('workbench-empty-back-btn');
    fireEvent.click(emptyBackBtn);
    expect(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i })).toBeTruthy();

    // Seed demo profile + clone second profile so profile switcher <select> renders
    fireEvent.click(screen.getByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await screen.findByText('Claude-US-Residential-01');
    fireEvent.click(screen.getByRole('button', { name: /克隆 \(Clone\)/i }));
    await screen.findByText('Claude-US-Residential-01 (Clone)');

    const profiles = await baseApi.listProfiles();
    const primaryProf = profiles[0]!;
    const secondProf = profiles[1]!;

    // Launch primary profile -> Left rail switches to Scoped Keep-Alive Workbench Sidebar
    const launchBtns = screen.getAllByRole('button', { name: /启动 \(Launch\)/i });
    fireEvent.click(launchBtns[0]!);

    const scopedSidebar = await screen.findByTestId('workbench-scoped-sidebar');
    expect(within(scopedSidebar).getByTestId('workbench-back-to-profiles-btn')).toBeTruthy();
    expect(within(scopedSidebar).getByTestId('sidebar-workbench-power-btn').textContent).toContain(
      '停止',
    );
    expect(within(scopedSidebar).getByTestId('sidebar-workbench-profile-select')).toBeTruthy();
    expect(within(scopedSidebar).getByTestId('sidebar-desktop-running-dot')).toBeTruthy();

    // 2. Verify 100% Keep-Alive DOM preservation across all 4 view switches (zero unmounting!)
    const paneOverview = await screen.findByTestId('wb-pane-overview');
    const paneBrowser = screen.getByTestId('wb-pane-browser');
    const paneDesktop = screen.getByTestId('wb-pane-claude-desktop');
    const paneCode = screen.getByTestId('wb-pane-claude-code');

    expect(paneDesktop.className).toContain('wb-keepalive-pane--active');
    expect(paneBrowser.className).toContain('wb-keepalive-pane--hidden');
    // Zero IsolatedWindowControlBar inside streamlined Claude Desktop pane
    expect(
      within(paneDesktop).queryByRole('button', { name: /打开 Claude\.ai 独立隔离窗口/i }),
    ).toBeNull();
    expect(
      (within(paneDesktop).getByTestId('vnc-advanced-settings-details') as HTMLDetailsElement).open,
    ).toBe(false);

    // Switch through Overview -> Browser -> Claude Code -> Claude Desktop and confirm exact same DOM nodes stay mounted
    fireEvent.click(screen.getByTestId('workbench-nav-overview'));
    expect(screen.getByTestId('wb-pane-overview')).toBe(paneOverview);
    expect(paneOverview.className).toContain('wb-keepalive-pane--active');
    expect(paneDesktop.className).toContain('wb-keepalive-pane--hidden');

    fireEvent.click(screen.getByTestId('workbench-nav-claude-code'));
    expect(screen.getByTestId('wb-pane-claude-code')).toBe(paneCode);
    expect(paneCode.className).toContain('wb-keepalive-pane--active');

    // 3. Verify Interactive EmbeddedTerminalView auto-attach, Run claude quick button, and custom command streaming
    await waitFor(() => {
      expect(manageTermSpy).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'open', profileId: primaryProf.id }),
      );
      expect(screen.getByTestId('embedded-terminal-fallback').textContent).toContain(
        'Clean-Room PTY',
      );
    });

    fireEvent.click(screen.getByTestId('embedded-terminal-run-claude-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('embedded-terminal-fallback').textContent).toContain(
        'Claude Code Clean-Room CLI',
      );
    });

    const termInput = screen.getByTestId('embedded-terminal-fallback-input');
    fireEvent.change(termInput, { target: { value: 'pwd' } });
    fireEvent.submit(termInput.closest('form')!);
    await waitFor(() => {
      expect(screen.getByTestId('embedded-terminal-fallback').textContent).toContain(
        '[clean-room] executed: pwd',
      );
    });

    // 4. Guest xdg-open auto-navigation to Browser + background unread redirect badge
    await act(async () => {
      await baseApi.manageEmbeddedBrowser({
        action: 'open-tab',
        profileId: primaryProf.id,
        url: 'https://docs.anthropic.com/en/docs',
        activate: true,
        fromGuestRedirect: true,
        redirectSource: 'xdg-open',
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('workbench-nav-browser').getAttribute('aria-current')).toBe('page');
      expect(screen.getByTestId('app-notice-banner').textContent).toContain(
        '已拦截虚拟机外链并在内嵌浏览器打开',
      );
    });

    // Open a second background redirected tab while Tab 1 remains active -> sidebar unread badge & tab unread dot stay visible!
    await act(async () => {
      await baseApi.manageEmbeddedBrowser({
        action: 'open-tab',
        profileId: primaryProf.id,
        url: 'https://claude.ai/oauth/authorize?client_id=claude-code',
        activate: false,
        fromGuestRedirect: true,
        redirectSource: 'claude-code',
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('sidebar-browser-unread-badge').textContent).toBe('1');
      expect(screen.getByTestId('browser-tab-unread-dot')).toBeTruthy();
    });

    // 5. Opening a React Modal over EmbeddedBrowserView IMMEDIATELY sends set-viewport visible: false
    manageBrowserSpy.mockClear();
    fireEvent.click(screen.getByTestId('sidebar-check-updates-btn'));
    const updateModal = await screen.findByRole('dialog', {
      name: /应用内安全更新/i,
    });
    await waitFor(() => {
      expect(manageBrowserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: primaryProf.id,
          visible: false,
        }),
      );
    });
    fireEvent.click(within(updateModal).getByRole('button', { name: /关闭/i }));

    // Activate the second (claude-code OAuth) tab -> unread badge clears to 0
    const allTabs = within(screen.getByTestId('embedded-browser-tabstrip')).getAllByRole('tab');
    expect(allTabs).toHaveLength(2);
    fireEvent.click(allTabs[1]!);
    await waitFor(() => {
      expect(screen.queryByTestId('sidebar-browser-unread-badge')).toBeNull();
    });

    // 6. Navigate OAuth tab to loopback callback -> auto-navigates back to Claude Code 终端 with ok banner!
    const urlInput = screen.getByTestId('embedded-browser-url-input') as HTMLInputElement;
    fireEvent.focus(urlInput);
    fireEvent.change(urlInput, {
      target: { value: 'http://127.0.0.1:54545/callback?code=oauth_done_123&state=xyz' },
    });
    fireEvent.submit(urlInput.closest('form')!);

    await waitFor(() => {
      expect(screen.getByTestId('workbench-nav-claude-code').getAttribute('aria-current')).toBe(
        'page',
      );
      expect(screen.getByTestId('app-notice-banner').textContent).toContain(
        'OAuth 登录回调已自动交接至隔离环境',
      );
    });

    // 6b. Switch back to 浏览器, click "+ 新建标签页" -> defaults to https://www.google.com/, and omnibox keyword searches Google!
    fireEvent.click(screen.getByTestId('workbench-nav-browser'));
    fireEvent.click(screen.getByTestId('embedded-browser-new-tab-btn'));
    await waitFor(() => {
      expect((screen.getByTestId('embedded-browser-url-input') as HTMLInputElement).value).toBe(
        'https://www.google.com/',
      );
    });
    const searchUrlInput = screen.getByTestId('embedded-browser-url-input') as HTMLInputElement;
    fireEvent.focus(searchUrlInput);
    fireEvent.change(searchUrlInput, { target: { value: 'claude code docs' } });
    fireEvent.submit(searchUrlInput.closest('form')!);
    await waitFor(() => {
      expect((screen.getByTestId('embedded-browser-url-input') as HTMLInputElement).value).toBe(
        'https://www.google.com/search?q=claude%20code%20docs',
      );
    });
    fireEvent.click(screen.getByTestId('workbench-nav-claude-code'));

    // 7. Switch to stopped second profile via sidebar compact <select> -> BOTH terminal AND browser show unified stopped instance overlay!
    fireEvent.change(screen.getByTestId('sidebar-workbench-profile-select'), {
      target: { value: secondProf.id },
    });
    expect(await screen.findByTestId('embedded-terminal-stopped-overlay')).toBeTruthy();
    expect(screen.getByTestId('embedded-terminal-launch-btn')).toBeTruthy();

    fireEvent.click(screen.getByTestId('workbench-nav-browser'));
    expect(await screen.findByTestId('embedded-browser-stopped-overlay')).toBeTruthy();
    expect(screen.getByTestId('embedded-browser-launch-btn')).toBeTruthy();

    // Switch back to running primaryProf and click 停止 -> embedded browser tabs immediately close and stopped overlay appears!
    fireEvent.change(screen.getByTestId('sidebar-workbench-profile-select'), {
      target: { value: primaryProf.id },
    });
    await waitFor(() => {
      expect(screen.queryByTestId('embedded-browser-stopped-overlay')).toBeNull();
    });
    fireEvent.click(screen.getByTestId('sidebar-workbench-power-btn'));
    expect(await screen.findByTestId('embedded-browser-stopped-overlay')).toBeTruthy();

    // Return to Profiles list via ← 返回环境列表 button
    fireEvent.click(screen.getByTestId('workbench-back-to-profiles-btn'));
    expect(await screen.findByRole('region', { name: 'Isolated Claude Profiles' })).toBeTruthy();
  });

  it('preserves Workbench session across ← 返回环境列表 while hiding native WebContentsView, prevents TranslationDrawer Settings modal occlusion, redacts OAuth URLs, and re-syncs bounds on banner shift', async () => {
    const fsMod = (await import('node:fs/promises' as string)) as {
      readFile: (path: string, encoding: string) => Promise<string>;
    };
    let stylesText: string;
    try {
      stylesText = await fsMod.readFile('src/renderer/styles.css', 'utf8');
    } catch {
      stylesText = await fsMod.readFile('apps/desktop/src/renderer/styles.css', 'utf8');
    }
    expect(stylesText).toMatch(
      /\.embedded-browser-shell\s*\{[^}]*flex:\s*1;[^}]*block-size:\s*100%;[^}]*min-block-size:\s*0;/s,
    );
    expect(stylesText).not.toMatch(
      /\.embedded-browser-shell\s*\{[^}]*min-block-size:\s*calc\(100dvh/s,
    );

    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const manageBrowserSpy = vi.spyOn(baseApi, 'manageEmbeddedBrowser');
    window.claudedeck = baseApi;

    render(<App />);

    // Seed demo profile and launch into Workbench
    fireEvent.click(await screen.findByRole('button', { name: /一键创建演示代理与示例环境/i }));
    await screen.findByText('Claude-US-Residential-01');
    const [prof] = await baseApi.listProfiles();
    expect(prof).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /启动 \(Launch\)/i }));
    await screen.findByTestId('workbench-scoped-sidebar');

    const paneBrowser = await screen.findByTestId('wb-pane-browser');
    const paneDesktop = screen.getByTestId('wb-pane-claude-desktop');
    const paneCode = screen.getByTestId('wb-pane-claude-code');

    // Run a command inside Claude Code 终端 so live session transcript exists before section switch
    fireEvent.click(screen.getByTestId('workbench-nav-claude-code'));
    const termInput = await screen.findByTestId('embedded-terminal-fallback-input');
    fireEvent.change(termInput, { target: { value: 'echo keepalive-across-sections-ok' } });
    fireEvent.submit(termInput.closest('form')!);
    await waitFor(() => {
      expect(screen.getByTestId('embedded-terminal-fallback').textContent).toContain(
        'keepalive-across-sections-ok',
      );
    });

    // Switch to 浏览器 and open a tab with sensitive OAuth query parameters & hash fragment
    fireEvent.click(screen.getByTestId('workbench-nav-browser'));
    const stageEl = screen.getByTestId('embedded-browser-stage');
    let simulatedStageTop = 148;
    vi.spyOn(stageEl, 'getBoundingClientRect').mockImplementation(
      () =>
        ({
          x: 250,
          y: simulatedStageTop,
          left: 250,
          top: simulatedStageTop,
          right: 1150,
          bottom: simulatedStageTop + 520,
          width: 900,
          height: 520,
          toJSON: () => ({}),
        }) as DOMRect,
    );

    const sensitiveUrl =
      'https://claude.ai/oauth/authorize?client_id=claude-code&code=oauth_secret_999&state=csrf_state_888&token=tok_secret_777#access_token=frag_secret_666';
    await act(async () => {
      await baseApi.manageEmbeddedBrowser({
        action: 'open-tab',
        profileId: prof!.id,
        url: sensitiveUrl,
        activate: true,
        fromGuestRedirect: false,
        redirectSource: 'manual',
      });
    });

    await waitFor(() => {
      expect(manageBrowserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: prof!.id,
          visible: true,
          bounds: expect.objectContaining({ y: 148, width: 900, height: 520 }),
        }),
      );
    });

    // Verify passive DOM backdrop, tab tooltip, AND unfocused omnibox URL input redact sensitive query params/fragments
    const backdropUrlText = screen.getByTestId('embedded-browser-active-url').textContent ?? '';
    expect(backdropUrlText).toContain('[REDACTED]');
    expect(backdropUrlText).not.toContain('oauth_secret_999');
    expect(backdropUrlText).not.toContain('csrf_state_888');
    expect(backdropUrlText).not.toContain('tok_secret_777');
    expect(backdropUrlText).not.toContain('frag_secret_666');

    const tabBtn = within(screen.getByTestId('embedded-browser-tabstrip')).getByRole('tab');
    const tabTooltip = tabBtn.getAttribute('title') ?? '';
    expect(tabTooltip).not.toContain('oauth_secret_999');
    expect(tabTooltip).not.toContain('csrf_state_888');
    expect(tabTooltip).not.toContain('tok_secret_777');
    expect(tabTooltip).not.toContain('frag_secret_666');
    const omniboxVal = (screen.getByTestId('embedded-browser-url-input') as HTMLInputElement).value;
    expect(omniboxVal).toBe(redactBrowserDisplayUrl(sensitiveUrl));
    expect(omniboxVal).not.toContain('oauth_secret_999');
    expect(omniboxVal).not.toContain('csrf_state_888');
    expect(omniboxVal).not.toContain('tok_secret_777');
    expect(omniboxVal).not.toContain('frag_secret_666');

    // Dismissing top app-notice-banner shifts stage.top up -> EmbeddedBrowserView immediately re-syncs y bounds!
    manageBrowserSpy.mockClear();
    simulatedStageTop = 96;
    const noticeBanner = screen.getByTestId('app-notice-banner');
    fireEvent.click(within(noticeBanner).getByRole('button', { name: /关闭/i }));
    await waitFor(() => {
      expect(manageBrowserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: prof!.id,
          visible: true,
          bounds: expect.objectContaining({ y: 96, width: 900, height: 520 }),
        }),
      );
    });

    // 1. Opening TranslationDrawer's Settings modal while on 浏览器 immediately hides native WebContentsView (visible: false) and restores visible: true on close!
    fireEvent.click(screen.getByTestId('embedded-browser-translator-btn'));
    const browserTranslator = await screen.findByTestId('embedded-browser-translator-drawer');

    manageBrowserSpy.mockClear();
    fireEvent.click(within(browserTranslator).getByTestId('translation-open-settings-btn'));
    const translatorSettingsDialog = await screen.findByRole('dialog', {
      name: /双向翻译引擎与额度设置/i,
    });

    await waitFor(() => {
      expect(manageBrowserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: prof!.id,
          visible: false,
        }),
      );
    });

    manageBrowserSpy.mockClear();
    fireEvent.click(within(translatorSettingsDialog).getByRole('button', { name: /Close modal/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(manageBrowserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: prof!.id,
          visible: true,
        }),
      );
    });

    // 2. Clicking ← 返回环境列表 immediately sends set-viewport visible: false while keeping Workbench mounted & alive!
    manageBrowserSpy.mockClear();
    fireEvent.click(screen.getByTestId('workbench-back-to-profiles-btn'));
    expect(await screen.findByRole('region', { name: 'Isolated Claude Profiles' })).toBeTruthy();

    await waitFor(() => {
      expect(manageBrowserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: prof!.id,
          visible: false,
        }),
      );
    });

    const keepaliveWrapper = screen.getByTestId('workbench-section-keepalive');
    expect(keepaliveWrapper.hidden).toBe(true);
    expect(screen.getByTestId('wb-pane-browser')).toBe(paneBrowser);
    expect(screen.getByTestId('wb-pane-claude-desktop')).toBe(paneDesktop);
    expect(screen.getByTestId('wb-pane-claude-code')).toBe(paneCode);

    // Returning to 隔离工作台 restores native WebContentsView (visible: true) and preserves exact DOM & terminal state!
    manageBrowserSpy.mockClear();
    fireEvent.click(screen.getByRole('button', { name: /隔离工作台/i }));

    await waitFor(() => {
      expect(keepaliveWrapper.hidden).toBe(false);
      expect(screen.getByTestId('workbench-nav-browser').getAttribute('aria-current')).toBe('page');
      expect(manageBrowserSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: prof!.id,
          visible: true,
        }),
      );
    });

    expect(screen.getByTestId('wb-pane-browser')).toBe(paneBrowser);
    expect(screen.getByTestId('wb-pane-claude-desktop')).toBe(paneDesktop);
    expect(screen.getByTestId('wb-pane-claude-code')).toBe(paneCode);

    fireEvent.click(screen.getByTestId('workbench-nav-claude-code'));
    expect(screen.getByTestId('embedded-terminal-fallback').textContent).toContain(
      'keepalive-across-sections-ok',
    );
  });

  it('hardens host:port omnibox resolution, diagnostic OAuth query/fragment redaction, transitional status labels, default workbench view preservation, and stale PTY session exit isolation', async () => {
    // 1. resolveOmniboxInputToUrl host:port, loopback, schemes, and search queries
    expect(resolveOmniboxInputToUrl('example.com:8443')).toBe('https://example.com:8443');
    expect(resolveOmniboxInputToUrl('example.com:8443/v1/status')).toBe(
      'https://example.com:8443/v1/status',
    );
    expect(resolveOmniboxInputToUrl('localhost:3000')).toBe('http://localhost:3000');
    expect(resolveOmniboxInputToUrl('127.0.0.1:54545/callback?code=abc')).toBe(
      'http://127.0.0.1:54545/callback?code=abc',
    );
    expect(resolveOmniboxInputToUrl('about:blank')).toBe('about:blank');
    expect(resolveOmniboxInputToUrl('data:text/plain,hello')).toBe('data:text/plain,hello');
    expect(resolveOmniboxInputToUrl('claude:settings')).toBe('claude:settings');
    expect(resolveOmniboxInputToUrl('javascript:alert(1)')).toBe('javascript:alert(1)');
    expect(resolveOmniboxInputToUrl('https://claude.ai/chats')).toBe('https://claude.ai/chats');
    expect(resolveOmniboxInputToUrl('site:anthropic.com')).toBe(
      'https://www.google.com/search?q=site%3Aanthropic.com',
    );

    // 2. sanitizeDiagnosticText expanded query & #fragment OAuth secret redaction
    const rawOAuthDiag =
      'Callback failed at https://claude.ai/cb?code=c1&state=st1&session=ses1&nonce=n1&code_verifier=cv1&ticket=tk1&otp=999111&client_secret=cs1&api_key=ak1#access_token=at1&refresh_token=rt1&id_token=idt1';
    const cleanedDiag = sanitizeDiagnosticText(rawOAuthDiag, []) ?? '';
    for (const leaked of [
      'c1',
      'st1',
      'ses1',
      'n1',
      'cv1',
      'tk1',
      '999111',
      'cs1',
      'ak1',
      'at1',
      'rt1',
      'idt1',
    ]) {
      expect(cleanedDiag).not.toContain(`=${leaked}`);
    }
    expect(cleanedDiag).toContain('code=[REDACTED]');
    expect(cleanedDiag).toContain('#access_token=[REDACTED]');
    expect(cleanedDiag).toContain('&refresh_token=[REDACTED]');
    expect(cleanedDiag).toContain('&id_token=[REDACTED]');

    // 3. EmbeddedTerminalView ignores delayed exit events from a stale PTY sessionId
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Hardening v020 Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
    });
    const prof = await baseApi.createProfile({
      name: 'Hardened-Profile-v020',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    await baseApi.startProfileRuntime(prof.id);
    const runningProf = (await baseApi.listProfiles())[0]!;

    const termListeners = new Set<
      Parameters<NonNullable<ClaudeDeckBridgeApi['onGuestTerminalEvent']>>[0]
    >();
    const termApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      manageGuestTerminal: vi.fn(async () => ({
        profileId: runningProf.id,
        sessionId: 'pty_active_2',
        running: true,
        cols: 100,
        rows: 28,
        workspaceUser: runningProf.fingerprint.guestUsers.workspaceUser,
        bufferedOutput: 'active-session-ready$ ',
      })),
      onGuestTerminalEvent: (cb) => {
        termListeners.add(cb);
        return () => termListeners.delete(cb);
      },
    };

    const { unmount: unmountTerm } = render(
      <LocaleProvider>
        <EmbeddedTerminalView
          profile={runningProf}
          runtimeInfo={null}
          api={termApi}
          isVisible={true}
          onLaunchProfile={vi.fn()}
        />
      </LocaleProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('embedded-terminal-session-badge').className).toContain(
        'badge--ok',
      );
      expect(screen.getByTestId('embedded-terminal-fallback').textContent).toContain(
        'active-session-ready$',
      );
    });

    // Emit stale exit from old PTY session 'pty_stale_1' -> MUST be ignored!
    act(() => {
      for (const listener of termListeners) {
        listener({
          profileId: runningProf.id,
          sessionId: 'pty_stale_1',
          kind: 'exit',
          exitCode: 0,
        });
      }
    });
    expect(screen.getByTestId('embedded-terminal-session-badge').className).toContain('badge--ok');
    expect(screen.getByTestId('embedded-terminal-fallback').textContent).not.toContain(
      'PTY exited',
    );
    unmountTerm();

    // 4. Transitional status badges in ActiveWorkbenchView and default activeWorkbenchProfile view preservation in App
    for (const [status, expectedZh] of [
      ['verifying_egress', '核验中'],
      ['provisioning', '启动中'],
      ['stopping', '停止中'],
      ['error', '异常'],
    ] as const) {
      const { unmount: unmountStatus } = render(
        <LocaleProvider>
          <ActiveWorkbenchView
            profiles={[{ ...runningProf, status }]}
            selectedProfileId={runningProf.id}
            api={baseApi}
            activeView="overview"
            onSelectProfileId={vi.fn()}
            onLaunchProfile={vi.fn()}
            onStopProfile={vi.fn()}
          />
        </LocaleProvider>,
      );
      expect(screen.getByText(expectedZh)).toBeTruthy();
      expect(screen.queryByText('已停止')).toBeNull();
      unmountStatus();
    }
  });

  it('renders EmbeddedBrowserView error recovery card (hiding native viewport), transient download pill, Cmd+F find bar, zoom badge, and middle-click tab close', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Power UX Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Res-Exit',
    });
    const prof = await baseApi.createProfile({
      name: 'Browser-PowerUX-01',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    await baseApi.startProfileRuntime(prof.id);
    const runningProf = (await baseApi.listProfiles())[0]!;

    // 1. Error recovery card: hides native WebContentsView (visible: false), triggers reload & onVerifyEgress
    const onVerifyEgressSpy = vi.fn();
    const errorSnap: EmbeddedBrowserStateSnapshot = {
      profileId: runningProf.id,
      partition: `persist:claudedeck-${runningProf.id}`,
      proxyPort: runningProf.proxy.dedicatedMixedPort,
      appliedTz: 'America/Los_Angeles',
      appliedLocale: 'en-US',
      cdpOverridesApplied: true,
      activeTabId: 'tab_err_1',
      unreadRedirectCount: 0,
      viewportVisible: false,
      tabs: [
        {
          tabId: 'tab_err_1',
          url: 'https://checkout.stripe.com/pay',
          title: 'Stripe Checkout',
          isLoading: false,
          canGoBack: false,
          canGoForward: false,
          unreadRedirect: false,
          redirectSource: 'manual',
          loadError: {
            errorCode: -130,
            errorDescription: 'ERR_PROXY_CONNECTION_FAILED',
            failedUrl: 'https://checkout.stripe.com/pay?secret=xyz',
            category: 'proxy-blocked',
            occurredAt: new Date().toISOString(),
          },
          zoomFactor: 1,
          createdAt: new Date().toISOString(),
        },
      ],
      lastOAuthEvent: null,
      downloads: [],
      findState: null,
    };
    const errorManageSpy = vi.fn(async () => errorSnap);
    const errorApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      manageEmbeddedBrowser: errorManageSpy,
    };

    const { unmount: unmountErr } = render(
      <LocaleProvider>
        <EmbeddedBrowserView
          profile={runningProf}
          api={errorApi}
          isVisible={true}
          browserState={errorSnap}
          onVerifyEgress={onVerifyEgressSpy}
        />
      </LocaleProvider>,
    );

    const errorCard = await screen.findByTestId('eb-error-card');
    expect(within(errorCard).getByText('代理出口连接被拦截')).toBeTruthy();
    expect(screen.getByTestId('eb-error-meta').textContent).toContain('checkout.stripe.com');
    expect(screen.getByTestId('eb-error-meta').textContent).toContain('ERR_PROXY_CONNECTION_FAILED');
    expect(screen.getByTestId('eb-error-meta').textContent).toContain(
      `:${runningProf.proxy.dedicatedMixedPort}`,
    );

    await waitFor(() => {
      expect(errorManageSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'set-viewport',
          profileId: runningProf.id,
          visible: false,
        }),
      );
    });

    fireEvent.click(screen.getByTestId('eb-error-retry-btn'));
    await waitFor(() => {
      expect(errorManageSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'navigate',
          profileId: runningProf.id,
          tabId: 'tab_err_1',
          navAction: 'reload',
        }),
      );
    });

    fireEvent.click(screen.getByTestId('eb-error-verify-btn'));
    await waitFor(() => {
      expect(onVerifyEgressSpy).toHaveBeenCalledWith(runningProf.id);
    });
    unmountErr();

    // 2. Transient download pill: progressing % -> completed Reveal + Push to VM + dismiss
    const baseDlSnap: EmbeddedBrowserStateSnapshot = {
      ...errorSnap,
      tabs: [{ ...errorSnap.tabs[0]!, loadError: null }],
      downloads: [
        {
          id: 'dl_1',
          fileName: 'invoice-2026-q4.pdf',
          savePath: '/tmp/invoice-2026-q4.pdf',
          totalBytes: 2048,
          receivedBytes: 1024,
          state: 'progressing',
          startedAt: new Date().toISOString(),
          completedAt: null,
        },
      ],
    };
    const dlManageSpy = vi.fn(async () => baseDlSnap);
    const dlApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      manageEmbeddedBrowser: dlManageSpy,
    };

    const { rerender: rerenderDl, unmount: unmountDl } = render(
      <LocaleProvider>
        <EmbeddedBrowserView
          profile={runningProf}
          api={dlApi}
          isVisible={true}
          browserState={baseDlSnap}
        />
      </LocaleProvider>,
    );

    expect(screen.getByTestId('eb-download-pill')).toBeTruthy();
    expect(screen.getByTestId('eb-download-progress').textContent).toBe('50%');

    const completedDlSnap: EmbeddedBrowserStateSnapshot = {
      ...baseDlSnap,
      downloads: [
        {
          ...baseDlSnap.downloads[0]!,
          receivedBytes: 2048,
          state: 'completed',
          completedAt: new Date().toISOString(),
        },
      ],
    };
    dlManageSpy.mockImplementation(async () => completedDlSnap);
    rerenderDl(
      <LocaleProvider>
        <EmbeddedBrowserView
          profile={runningProf}
          api={dlApi}
          isVisible={true}
          browserState={completedDlSnap}
        />
      </LocaleProvider>,
    );

    fireEvent.click(await screen.findByTestId('eb-download-reveal-btn'));
    await waitFor(() => {
      expect(dlManageSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'reveal-download',
          profileId: runningProf.id,
          downloadId: 'dl_1',
        }),
      );
    });

    fireEvent.click(screen.getByTestId('eb-download-push-vm-btn'));
    await waitFor(() => {
      expect(dlManageSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'push-download-to-vm',
          profileId: runningProf.id,
          downloadId: 'dl_1',
        }),
      );
    });

    fireEvent.click(screen.getByTestId('eb-download-dismiss-btn'));
    expect(screen.queryByTestId('eb-download-pill')).toBeNull();
    unmountDl();

    // 3. Cmd+F find bar, non-100% zoom pill reset, and middle-click tab close against stateful MockBridge
    const manageSpy = vi.spyOn(baseApi, 'manageEmbeddedBrowser');
    const tab1Snap = await baseApi.manageEmbeddedBrowser({
      action: 'open-tab',
      profileId: runningProf.id,
      url: 'https://claude.ai/',
      activate: true,
      fromGuestRedirect: false,
      redirectSource: 'manual',
    });
    const tab1Id = tab1Snap.tabs[0]!.tabId;
    const tab2Snap = await baseApi.manageEmbeddedBrowser({
      action: 'open-tab',
      profileId: runningProf.id,
      url: 'https://docs.anthropic.com/',
      activate: true,
      fromGuestRedirect: false,
      redirectSource: 'manual',
    });
    const tab2Id = tab2Snap.tabs[1]!.tabId;

    const { unmount: unmountPower } = render(
      <LocaleProvider>
        <EmbeddedBrowserView profile={runningProf} api={baseApi} isVisible={true} />
      </LocaleProvider>,
    );

    await screen.findByTestId(`embedded-browser-tab-${tab2Id}`);
    expect(screen.queryByTestId('eb-zoom-pill')).toBeNull();
    expect(screen.queryByTestId('eb-find-bar')).toBeNull();

    // Cmd+= zooms in and shows non-100% zoom badge
    fireEvent.keyDown(window, { key: '=', metaKey: true });
    const zoomPill = await screen.findByTestId('eb-zoom-pill');
    expect(zoomPill.textContent).toBe('110%');

    // Clicking zoom pill resets to 100% and hides pill
    fireEvent.click(zoomPill);
    await waitFor(() => {
      expect(screen.queryByTestId('eb-zoom-pill')).toBeNull();
    });

    // Cmd+F opens floating find bar, typing finds 1/3, Enter steps to 2/3, Escape closes
    fireEvent.keyDown(window, { key: 'f', metaKey: true });
    const findInput = (await screen.findByTestId('eb-find-input')) as HTMLInputElement;
    fireEvent.change(findInput, { target: { value: 'Claude' } });
    await waitFor(() => {
      expect(screen.getByTestId('eb-find-count').textContent).toBe('1/3');
    });
    fireEvent.keyDown(findInput, { key: 'Enter' });
    await waitFor(() => {
      expect(screen.getByTestId('eb-find-count').textContent).toBe('2/3');
    });
    fireEvent.keyDown(findInput, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByTestId('eb-find-bar')).toBeNull();
    });
    expect(manageSpy).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'stop-find-in-page', profileId: runningProf.id }),
    );

    // Middle-click (auxclick button 1) closes tab1 without activating it
    manageSpy.mockClear();
    const tab1Container = screen.getByTestId(`embedded-browser-tab-${tab1Id}`);
    fireEvent(
      tab1Container,
      new MouseEvent('auxclick', { bubbles: true, cancelable: true, button: 1 }),
    );
    await waitFor(() => {
      expect(manageSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'close-tab',
          profileId: runningProf.id,
          tabId: tab1Id,
        }),
      );
      expect(screen.queryByTestId(`embedded-browser-tab-${tab1Id}`)).toBeNull();
    });
    expect(manageSpy).not.toHaveBeenCalledWith(
      expect.objectContaining({ action: 'activate-tab', tabId: tab1Id }),
    );
    unmountPower();
  });

  it('renders ProfilesView service reachability strip, IP class & split-exit pills, ProxyPoolView IP class pills, and ProfileFormModal Stripe 1-click override preset', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const proxies = await baseApi.importProxyContent({
      sourceName: 'Split Egress Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@dc-us.vultr.example.net:1080#US-DC-Primary',
        'socks5://u:p@us-sjc.isp.example.net:1080#US-Res-Stripe',
      ].join('\n'),
    });
    const primaryNode = proxies.nodes[0]!;
    const secondaryNode = proxies.nodes[1]!;

    const profA = await baseApi.createProfile({
      name: 'DC-Split-Profile',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: primaryNode.id,
      expectedCountryCode: 'US',
      domainExitOverrides: [
        {
          id: 'stripe-checkout',
          label: 'Stripe 支付专用出口',
          domainSuffixes: ['stripe.com', 'stripe.network', 'stripecdn.com'],
          targetMode: 'node',
          targetId: secondaryNode.id,
          enabled: true,
        },
      ],
      initialMounts: [],
    });
    const profB = await baseApi.createProfile({
      name: 'Res-Clean-Profile',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: secondaryNode.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    const enrichedProfA: Profile = {
      ...profA,
      geo: {
        ...profA.geo,
        resolvedExitIp: '45.32.10.22',
        resolvedCountryCode: 'US',
        resolvedTimezone: 'America/Los_Angeles',
        ispOrg: 'Vultr Holdings',
        ipClass: 'datacenter-hosting',
        reputationRisk: 'medium',
        serviceMatrix: {
          checkedAt: new Date().toISOString(),
          claudeWeb: { status: 'ok', httpStatus: 200, latencyMs: 112, detail: null },
          anthropicApi: { status: 'ok', httpStatus: 200, latencyMs: 78, detail: null },
          googleOauth: { status: 'challenged', httpStatus: 403, latencyMs: 190, detail: 'Captcha' },
          stripeCheckout: { status: 'tls-blocked', httpStatus: null, latencyMs: null, detail: 'TLS reset' },
          cloudflareTurnstile: { status: 'skipped', httpStatus: null, latencyMs: null, detail: null },
        },
      },
    };
    const enrichedProfB: Profile = {
      ...profB,
      geo: {
        ...profB.geo,
        resolvedExitIp: '73.162.88.141',
        resolvedCountryCode: 'US',
        resolvedTimezone: 'America/Los_Angeles',
        ispOrg: 'Comcast Cable',
        ipClass: 'residential-isp',
        reputationRisk: 'low',
        serviceMatrix: null,
      },
    };

    const { unmount: unmountProfiles } = render(
      <LocaleProvider>
        <ProfilesView
          profiles={[enrichedProfA, enrichedProfB]}
          proxyNodes={proxies.nodes}
          proxyChains={proxies.chains}
          busyProfileIds={new Set()}
          api={baseApi}
          onOpenCreateModal={vi.fn()}
          onOpenEditModal={vi.fn()}
          onLaunchProfile={vi.fn()}
          onStopProfile={vi.fn()}
          onOpenWorkbench={vi.fn()}
          onVerifyEgress={vi.fn()}
          onCloneProfile={vi.fn()}
          onResetIdentity={vi.fn()}
          onDeleteProfile={vi.fn()}
          onSeedDemoSetup={vi.fn()}
          onBatchVerifyEgress={vi.fn()}
          onBatchLaunchProfiles={vi.fn()}
          onBatchStopProfiles={vi.fn()}
          onTileTwoProfiles={vi.fn()}
          onOpenIsolatedWindow={vi.fn()}
          onProfilesImported={vi.fn()}
        />
      </LocaleProvider>,
    );

    const matrixStrip = screen.getByTestId('profile-service-matrix');
    expect(matrixStrip.textContent).toContain('Claude ✓');
    expect(matrixStrip.textContent).toContain('API ✓');
    expect(matrixStrip.textContent).toContain('Google !');
    expect(matrixStrip.textContent).toContain('Stripe ✗');
    expect(matrixStrip.textContent).not.toContain('CF');

    const dcPill = screen.getByTestId(`profile-ip-class-${enrichedProfA.id}`);
    expect(dcPill.textContent).toBe('机房');
    expect(dcPill.className).toContain('ip-class-pill--warn');

    const resPill = screen.getByTestId(`profile-ip-class-${enrichedProfB.id}`);
    expect(resPill.textContent).toBe('住宅');
    expect(resPill.className).not.toContain('ip-class-pill--warn');

    expect(screen.getByTestId('profile-domain-override-pill').textContent).toBe('分流 · Stripe');
    unmountProfiles();

    // ProxyPoolView node IP class pills
    const enrichedNodes: ProxyNode[] = [
      { ...primaryNode, ipClass: 'datacenter-hosting', ispOrg: 'Vultr Holdings' },
      { ...secondaryNode, ipClass: 'residential-isp', ispOrg: 'Comcast Cable' },
    ];
    const { unmount: unmountProxies } = render(
      <LocaleProvider>
        <ProxyPoolView
          proxiesState={{ ...proxies, nodes: enrichedNodes }}
          api={baseApi}
          onProxiesUpdated={vi.fn()}
        />
      </LocaleProvider>,
    );
    expect(screen.getByTestId(`node-ip-class-${primaryNode.id}`).textContent).toBe('机房');
    expect(screen.getByTestId(`node-ip-class-${secondaryNode.id}`).textContent).toBe('住宅');
    unmountProxies();

    // ProfileFormModal 1-click Stripe domain exit preset submits domainExitOverrides
    const createProfileSpy = vi.spyOn(baseApi, 'createProfile');
    const onSavedSpy = vi.fn();
    const onCloseSpy = vi.fn();
    render(
      <LocaleProvider>
        <ProfileFormModal
          open={true}
          editingProfile={null}
          proxyNodes={proxies.nodes}
          proxyChains={proxies.chains}
          api={baseApi}
          onClose={onCloseSpy}
          onSaved={onSavedSpy}
        />
      </LocaleProvider>,
    );

    const nameInput = screen.getByLabelText(/环境名称/i);
    fireEvent.change(nameInput, { target: { value: 'Stripe-Override-Profile' } });

    const addStripeBtn = screen.getByTestId('add-stripe-override-btn');
    fireEvent.click(addStripeBtn);

    expect(screen.getByTestId('domain-override-row-stripe-checkout')).toBeTruthy();
    expect(
      (screen.getByTestId('domain-override-domains-stripe-checkout') as HTMLInputElement).value,
    ).toBe('stripe.com, stripe.network, stripecdn.com');
    expect(
      (screen.getByTestId('domain-override-target-stripe-checkout') as HTMLSelectElement).value,
    ).toBe(`node:${secondaryNode.id}`);

    fireEvent.click(screen.getByRole('button', { name: /创建隔离环境/i }));
    await waitFor(() => {
      expect(createProfileSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Stripe-Override-Profile',
          domainExitOverrides: [
            {
              id: 'stripe-checkout',
              label: 'Stripe 支付专用出口',
              domainSuffixes: ['stripe.com', 'stripe.network', 'stripecdn.com'],
              targetMode: 'node',
              targetId: secondaryNode.id,
              enabled: true,
            },
          ],
        }),
      );
    });
  });
});

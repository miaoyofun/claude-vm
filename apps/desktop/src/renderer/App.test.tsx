// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

// Ensure classic JSX transform fallback works even if invoked via root vitest config without plugin-react
(globalThis as Record<string, unknown>).React = React;

import { App } from './App.js';
import { resetMockBridgeForTesting } from './bridge/mock-bridge.js';
import { ModalDialog } from './components/ModalDialog.js';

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

beforeEach(() => {
  delete window.claudedeck;
  resetMockBridgeForTesting();
});

afterEach(() => {
  cleanup();
});

describe('ClaudeDeck Desktop Console UI', () => {
  it('renders navigation rail, validates forbidden mount paths instantly in native <dialog>, and launches isolated workbench tabs', async () => {
    render(<App />);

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
      expect(screen.getByRole('tablist', { name: 'Workbench Isolated Surfaces' })).toBeTruthy();
    });

    const codeTab = screen.getByRole('tab', { name: /Claude Code 终端/i });
    fireEvent.click(codeTab);
    expect(codeTab.getAttribute('aria-selected')).toBe('true');

    await waitFor(() => {
      expect(screen.getAllByText('America/Los_Angeles').length).toBeGreaterThan(0);
      expect(screen.getAllByText('en_US.UTF-8').length).toBeGreaterThan(0);
    });

    const diagTab = screen.getByRole('tab', { name: /安全与指纹自检/i });
    fireEvent.click(diagTab);
    await waitFor(() => {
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
    expect(await screen.findByText(/All Guardrails Enforced/i)).toBeTruthy();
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
    expect(screen.getByText('3 Hops')).toBeTruthy();
  });
});

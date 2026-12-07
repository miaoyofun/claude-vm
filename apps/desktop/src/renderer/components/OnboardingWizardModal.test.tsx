// @vitest-environment jsdom
import React, { useState } from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  ClaudeDeckBridgeApi,
  HostRuntimeCapabilities,
  IsolatedWindowTarget,
  LimaInstallInfo,
  LocalProxyClientDiscovery,
  MihomoInstallInfo,
  Profile,
  ProxiesStateSnapshot,
} from '@claudedeck/shared';

(globalThis as Record<string, unknown>).React = React;

import { getBridgeApi, resetMockBridgeForTesting } from '../bridge/mock-bridge.js';
import { LocaleProvider } from '../i18n/LocaleContext.js';
import { OnboardingWizardModal, redactDisplayHomePath } from './OnboardingWizardModal.js';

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

beforeEach(() => {
  delete window.claudedeck;
  resetMockBridgeForTesting();
  try {
    window.localStorage.removeItem('claudedeck:ui-lang');
  } catch {
    // ignore
  }
  document.documentElement.lang = '';
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: {
      writeText: vi.fn(async () => undefined),
      readText: vi.fn(async () => ''),
    },
  });
});

afterEach(() => {
  cleanup();
  if (originalClipboardDescriptor) {
    Object.defineProperty(navigator, 'clipboard', originalClipboardDescriptor);
  }
});

interface WizardHarnessProps {
  api: ClaudeDeckBridgeApi;
  initialProfiles?: Profile[];
  initialProxies?: ProxiesStateSnapshot;
  onClose?: () => void;
  onDismissForLater?: () => void;
  onProfileCreated?: (profile: Profile) => void;
  onRefreshState?: () => Promise<void> | void;
  onLaunchProfile?: (profileId: string) => void;
  onOpenIsolatedWindow?: (profileId: string, target: IsolatedWindowTarget) => void;
}

function WizardHarness({
  api,
  initialProfiles = [],
  initialProxies = {
    sources: [],
    nodes: [],
    chains: [],
    mihomoRunning: false,
    mihomoBinaryPath: null,
  },
  onClose = () => undefined,
  onDismissForLater,
  onProfileCreated = () => undefined,
  onRefreshState,
  onLaunchProfile = () => undefined,
  onOpenIsolatedWindow = () => undefined,
}: WizardHarnessProps) {
  const [profiles, setProfiles] = useState<Profile[]>(initialProfiles);
  const [proxiesState, setProxiesState] = useState<ProxiesStateSnapshot>(initialProxies);

  const handleRefresh = async () => {
    const [freshProfiles, freshProxies] = await Promise.all([
      api.listProfiles(),
      api.getProxiesState(),
    ]);
    setProfiles(freshProfiles);
    setProxiesState(freshProxies);
    await onRefreshState?.();
  };

  return (
    <LocaleProvider>
      <OnboardingWizardModal
        open={true}
        api={api}
        profiles={profiles}
        proxiesState={proxiesState}
        onClose={onClose}
        onDismissForLater={onDismissForLater}
        onProxiesUpdated={setProxiesState}
        onProfileCreated={(created) => {
          setProfiles((prev) => [...prev, created]);
          onProfileCreated(created);
        }}
        onRefreshState={handleRefresh}
        onLaunchProfile={onLaunchProfile}
        onOpenIsolatedWindow={onOpenIsolatedWindow}
      />
    </LocaleProvider>
  );
}

describe('OnboardingWizardModal & mock-bridge Lima/Mihomo methods', () => {
  it('enforces mock-bridge contracts for getLimaInstallInfo, installLimaRuntime, prepareLimaBaseVm, and installMihomoBinary', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });

    // Initially Lima and Mihomo are uninstalled in fresh mock bridge
    const initialCaps = await api.getHostRuntimeCapabilities();
    expect(initialCaps.hasLimactl).toBe(false);
    expect(initialCaps.limactlPath).toBeNull();

    const initialLima = await api.getLimaInstallInfo();
    expect(initialLima.installed).toBe(false);
    expect(initialLima.pinnedVersion).toBe('v2.3.0');

    // prepareLimaBaseVm rejects until Lima is installed
    await expect(api.prepareLimaBaseVm({ installGuestPackages: true })).rejects.toThrow(
      /Lima runtime is not installed/i,
    );

    // installMihomoBinary rejects empty {} (preserving App.test.tsx expectation) but accepts usePinnedOfficialRelease: true
    await expect(api.installMihomoBinary({})).rejects.toThrow(/expectedSha256/i);
    const mihomoRes = await api.installMihomoBinary({ usePinnedOfficialRelease: true });
    expect(mihomoRes.installed).toBe(true);
    expect(mihomoRes.sha256).toMatch(/^[0-9a-f]{64}$/);

    // installLimaRuntime flips hasLimactl = true, limaInstalled = true, baseVmStatus = 'not-created'
    const limaRes = await api.installLimaRuntime({ usePinnedOfficialRelease: true });
    expect(limaRes.installed).toBe(true);
    expect(limaRes.version).toBe('v2.3.0');

    const postInstallCaps = await api.getHostRuntimeCapabilities();
    expect(postInstallCaps.hasLimactl).toBe(true);
    expect(postInstallCaps.limactlPath).toBe(limaRes.binaryPath);

    const postInstallLima = await api.getLimaInstallInfo();
    expect(postInstallLima.installed).toBe(true);
    expect(postInstallLima.baseVmStatus).toBe('not-created');

    // prepareLimaBaseVm transitions baseVmStatus to 'running' and returns ready: true
    const prepRes = await api.prepareLimaBaseVm({ installGuestPackages: true });
    expect(prepRes.ready).toBe(true);
    expect(prepRes.vmStatus).toBe('running');
    expect((await api.getLimaInstallInfo()).baseVmStatus).toBe('running');
  });

  it('Step 1: renders host capabilities, triggers 1-click installLimaRuntime, copies brew command, and triggers optional prepareLimaBaseVm', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const installLimaSpy = vi.spyOn(api, 'installLimaRuntime');
    const prepareVmSpy = vi.spyOn(api, 'prepareLimaBaseVm');

    render(<WizardHarness api={api} />);

    // Card A built-in ready badge and Card C reassuring Debian 13 auto-pull message
    expect(await screen.findByText('已内置就绪')).toBeTruthy();
    expect(screen.getByText(/无需手动下载 Debian 镜像/i)).toBeTruthy();

    // Copy brew install lima command
    const copyBrewBtn = await screen.findByRole('button', { name: /复制 brew install lima/i });
    fireEvent.click(copyBrewBtn);
    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenCalledWith('brew install lima');
    });

    // Optional prepare button is not shown before Lima is installed
    expect(screen.queryByTestId('onboarding-prepare-vm-btn')).toBeNull();

    // Trigger 1-click Lima install (must render v2.3.0 and never vv2.3.0)
    const installBtn = await screen.findByTestId('onboarding-install-lima-btn');
    expect(installBtn.textContent).toContain('v2.3.0');
    expect(document.body.textContent).not.toContain('vv2.3.0');
    fireEvent.click(installBtn);

    await waitFor(() => {
      expect(installLimaSpy).toHaveBeenCalledWith({ usePinnedOfficialRelease: true });
      expect(screen.getByText('已就绪')).toBeTruthy();
    });
    expect(screen.getByText(/Lima 引擎 \(v2\.3\.0\)/)).toBeTruthy();
    expect(document.body.textContent).not.toContain('vv2.3.0');

    // Now optional Debian 13 base VM pre-warm button appears
    const prepareBtn = await screen.findByTestId('onboarding-prepare-vm-btn');
    fireEvent.click(prepareBtn);

    await waitFor(() => {
      expect(prepareVmSpy).toHaveBeenCalledWith({ installGuestPackages: true });
      expect(screen.getByText('运行中 · 已就绪')).toBeTruthy();
    });
    expect(screen.queryByTestId('onboarding-prepare-vm-btn')).toBeNull();
  });

  it('Step 1: renders native isolated window ready guidance on Windows hosts without showing macOS/Linux Lima installer', async () => {
    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const winApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      getHostRuntimeCapabilities: vi.fn(
        async (): Promise<HostRuntimeCapabilities> => ({
          platform: 'win32',
          arch: 'x64',
          hasLimactl: false,
          limactlPath: null,
          hasDocker: false,
          dockerPath: null,
          hasMihomo: false,
          mihomoPath: null,
          hasNativeNetns: false,
          hasWsl: true,
          supportsNativeIsolatedWindow: true,
          recommendedMode: 'preview-sandbox',
        }),
      ),
      getLimaInstallInfo: vi.fn(
        async (): Promise<LimaInstallInfo> => ({
          installed: false,
          binaryPath: null,
          managedInstallSupported: false,
          platform: 'win32',
          arch: 'x64',
          pinnedVersion: 'v2.3.0',
          recommendedAssetName: 'lima-2.3.0-Linux-x86_64.tar.gz',
          recommendedReleaseUrl: 'https://github.com/lima-vm/lima/releases',
          targetInstallDir: 'C:\\Users\\demo\\AppData\\Roaming\\Claude-VM\\lima',
          brewCommand: null,
          baseVmName: 'claudedeck-base',
          baseVmStatus: 'unavailable',
        }),
      ),
    };

    render(<WizardHarness api={winApi} />);

    expect(await screen.findByText('Windows 原生独立窗口已就绪')).toBeTruthy();
    expect(screen.queryByTestId('onboarding-install-lima-btn')).toBeNull();
  });

  it('Step 2: triggers 1-click Mihomo install, local proxy client discovery + import, and pasted proxy URI import', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const installMihomoSpy = vi.spyOn(api, 'installMihomoBinary');
    const discoverSpy = vi.spyOn(api, 'discoverLocalProxyClients');
    const importClientSpy = vi.spyOn(api, 'importLocalProxyClient');
    const importContentSpy = vi.spyOn(api, 'importProxyContent');

    render(<WizardHarness api={api} />);

    // Navigate to Step 2 via Next button
    fireEvent.click(screen.getByRole('button', { name: '下一步' }));

    // 1. 1-click Mihomo install
    const mihomoBtn = await screen.findByTestId('onboarding-install-mihomo-btn');
    fireEvent.click(mihomoBtn);

    await waitFor(() => {
      expect(installMihomoSpy).toHaveBeenCalledWith({ usePinnedOfficialRelease: true });
      expect(screen.getByText('Mihomo 已就绪')).toBeTruthy();
    });

    // 2. Discover local Clash / Surge clients & 1-click import
    expect(screen.getByText('已就绪节点: 0')).toBeTruthy();
    fireEvent.click(screen.getByTestId('onboarding-discover-proxies-btn'));

    await waitFor(() => {
      expect(discoverSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Clash Verge Rev/i)).toBeTruthy();
    });

    const firstClientImportBtn = screen.getByRole('button', {
      name: /导入 Clash Verge Rev/i,
    });
    fireEvent.click(firstClientImportBtn);

    await waitFor(() => {
      expect(importClientSpy).toHaveBeenCalledWith('local-clash-verge-work');
      expect(screen.getByText('已就绪节点: 3')).toBeTruthy();
    });

    // 3. Quick Paste Import of proxy URI
    const pasteTextarea = screen.getByTestId('onboarding-proxy-content-input');
    fireEvent.change(pasteTextarea, {
      target: {
        value: 'socks5://alice:secret@us-west.residential.example.net:1080#US-West-Res',
      },
    });
    fireEvent.click(screen.getByTestId('onboarding-import-proxy-btn'));

    await waitFor(() => {
      expect(importContentSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          sourceName: '新手引导导入',
          kind: 'uri-list',
        }),
      );
      expect(screen.getByText('已就绪节点: 4')).toBeTruthy();
    });
  });

  it('Step 3: updates translation settings via updateTranslationSettings and advances to Step 4', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const updateTxSpy = vi.spyOn(api, 'updateTranslationSettings');

    render(<WizardHarness api={api} />);

    // Jump to Step 3 via stepper
    const nav = screen.getByRole('navigation', { name: '配置步骤' });
    fireEvent.click(within(nav).getByRole('button', { name: /3\. 双向翻译/ }));

    expect(await screen.findByText('免 Key 双端点翻译已内置就绪')).toBeTruthy();

    // Toggle auto-translate output off, switch channel to DeepSeek, enter API key
    const autoOutputCheckbox = screen.getByLabelText('Claude 回复自动译为中文对照') as HTMLInputElement;
    expect(autoOutputCheckbox.checked).toBe(true);
    fireEvent.click(autoOutputCheckbox);
    expect(autoOutputCheckbox.checked).toBe(false);

    const channelSelect = screen.getByLabelText('翻译引擎渠道');
    fireEvent.change(channelSelect, { target: { value: 'deepseek' } });

    const apiKeyInput = await screen.findByLabelText(/DeepSeek API Key/i);
    fireEvent.change(apiKeyInput, { target: { value: 'sk-deepseek-test-123456' } });

    fireEvent.click(screen.getByTestId('onboarding-save-translation-btn'));

    await waitFor(() => {
      expect(updateTxSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          enabled: true,
          inputEnabled: true,
          outputEnabled: false,
          engine: 'deepseek',
          deepseekApiKey: 'sk-deepseek-test-123456',
        }),
      );
      // Automatically advances to Step 4
      expect(screen.getByTestId('onboarding-profile-name-input')).toBeTruthy();
    });
  });

  it('Step 4: creates first profile, verifies egress IP/timezone, and invokes onLaunchProfile and onOpenIsolatedWindow', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    await api.installLimaRuntime({ usePinnedOfficialRelease: true });
    const initialProxies = await api.importProxyContent({
      sourceName: 'Seed Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-SanJose',
    });

    const createProfileSpy = vi.spyOn(api, 'createProfile');
    const verifyEgressSpy = vi.spyOn(api, 'verifyProfileEgress');
    const onProfileCreated = vi.fn();
    const onLaunchProfile = vi.fn();
    const onOpenIsolatedWindow = vi.fn();
    const onClose = vi.fn();

    const { unmount } = render(
      <WizardHarness
        api={api}
        initialProxies={initialProxies}
        onProfileCreated={onProfileCreated}
        onLaunchProfile={onLaunchProfile}
        onOpenIsolatedWindow={onOpenIsolatedWindow}
        onClose={onClose}
      />,
    );

    // Jump to Step 4
    const nav = screen.getByRole('navigation', { name: '配置步骤' });
    fireEvent.click(within(nav).getByRole('button', { name: /4\. 创建环境/ }));

    const nameInput = (await screen.findByTestId(
      'onboarding-profile-name-input',
    )) as HTMLInputElement;
    expect(nameInput.value).toBe('Claude 主力环境');
    fireEvent.change(nameInput, { target: { value: 'Claude 美西主力工作台' } });

    // Submit 1-click create & verify in default vm-desktop mode ('local-vm')
    fireEvent.click(screen.getByTestId('onboarding-create-verify-btn'));

    const verifiedCard = await screen.findByTestId('onboarding-verified-card');
    expect(createProfileSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'Claude 美西主力工作台',
        group: 'Production',
        runtimeMode: 'local-vm',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: initialProxies.nodes[0]!.id,
      }),
    );
    expect(onProfileCreated).toHaveBeenCalledTimes(1);
    const createdId = onProfileCreated.mock.calls[0]![0].id as string;
    expect(verifyEgressSpy).toHaveBeenCalledWith(createdId);
    expect(verifiedCard.textContent).toMatch(/出口 IP: 73\.162\.88\.141 \(US\)/);
    expect(verifiedCard.textContent).toMatch(/锁定时区: America\/Los_Angeles/);

    // Launch VM workbench button triggers onLaunchProfile + onClose
    fireEvent.click(screen.getByTestId('onboarding-launch-vm-btn'));
    expect(onLaunchProfile).toHaveBeenCalledWith(createdId);
    expect(onClose).toHaveBeenCalledTimes(1);
    unmount();

    // Verify isolated-web mode without Lima uses 'preview-sandbox' and invokes onOpenIsolatedWindow(id, 'claude-web')
    resetMockBridgeForTesting();
    const cleanApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const webProxies = await cleanApi.importProxyContent({
      sourceName: 'Web Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@sg-relay.isp.example.net:1080#SG-Node',
    });
    const cleanCreateSpy = vi.spyOn(cleanApi, 'createProfile');
    const onOpenWeb = vi.fn();
    const onCloseWeb = vi.fn();

    render(
      <WizardHarness
        api={cleanApi}
        initialProxies={webProxies}
        onOpenIsolatedWindow={onOpenWeb}
        onClose={onCloseWeb}
      />,
    );

    const nav2 = screen.getByRole('navigation', { name: '配置步骤' });
    fireEvent.click(within(nav2).getByRole('button', { name: /4\. 创建环境/ }));

    fireEvent.click(
      await screen.findByLabelText(/独立反关联窗口（claude\.ai 网页端 · 零虚拟化依赖）/i),
    );
    fireEvent.click(screen.getByTestId('onboarding-create-verify-btn'));

    await screen.findByTestId('onboarding-verified-card');
    expect(cleanCreateSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        runtimeMode: 'preview-sandbox',
        proxyTargetId: webProxies.nodes[0]!.id,
      }),
    );

    const createdWebProfileId = (await cleanApi.listProfiles())[0]!.id;
    fireEvent.click(screen.getByTestId('onboarding-open-web-btn'));
    expect(onOpenWeb).toHaveBeenCalledWith(createdWebProfileId, 'claude-web');
    expect(onCloseWeb).toHaveBeenCalledTimes(1);
  });

  it('maintains aria-current="step", moves focus to step heading on Next/Back, excludes inactive steps from DOM, and preserves form state across steps', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const onDismissForLater = vi.fn();

    render(<WizardHarness api={api} onDismissForLater={onDismissForLater} />);

    const nav = screen.getByRole('navigation', { name: '配置步骤' });
    const step1Btn = within(nav).getByRole('button', { name: /1\. 运行底座/ });
    const step2Btn = within(nav).getByRole('button', { name: /2\. 代理与内核/ });
    const step4Btn = within(nav).getByRole('button', { name: /4\. 创建环境/ });

    // Step 1 active, Step 2/4 controls absent from DOM
    expect(step1Btn.getAttribute('aria-current')).toBe('step');
    expect(step2Btn.getAttribute('aria-current')).toBeNull();
    expect(screen.queryByTestId('onboarding-proxy-content-input')).toBeNull();
    expect(screen.queryByTestId('onboarding-profile-name-input')).toBeNull();

    // Advance via Next -> aria-current moves to Step 2 and focus moves to Step 2 heading (tabIndex=-1)
    fireEvent.click(screen.getByRole('button', { name: '下一步' }));
    await waitFor(() => {
      expect(step2Btn.getAttribute('aria-current')).toBe('step');
      expect(step1Btn.getAttribute('aria-current')).toBeNull();
    });
    const step2Heading = screen.getByTestId('onboarding-step-heading');
    expect(document.activeElement).toBe(step2Heading);

    // Enter draft text in Step 2
    const pasteTextarea = screen.getByTestId(
      'onboarding-proxy-content-input',
    ) as HTMLTextAreaElement;
    fireEvent.change(pasteTextarea, { target: { value: 'vless://draft-node-uri' } });

    // Jump to Step 4, edit profile name
    fireEvent.click(step4Btn);
    await waitFor(() => {
      expect(step4Btn.getAttribute('aria-current')).toBe('step');
    });
    expect(document.activeElement).toBe(screen.getByTestId('onboarding-step-heading'));
    expect(screen.queryByTestId('onboarding-proxy-content-input')).toBeNull();

    const profileNameInput = screen.getByTestId(
      'onboarding-profile-name-input',
    ) as HTMLInputElement;
    fireEvent.change(profileNameInput, { target: { value: 'Preserved Custom Profile' } });

    // Navigate Back twice (Step 4 -> Step 3 -> Step 2) and verify Step 2 draft is preserved
    fireEvent.click(screen.getByRole('button', { name: '上一步' }));
    fireEvent.click(screen.getByRole('button', { name: '上一步' }));
    await waitFor(() => {
      expect(step2Btn.getAttribute('aria-current')).toBe('step');
    });
    expect(
      (screen.getByTestId('onboarding-proxy-content-input') as HTMLTextAreaElement).value,
    ).toBe('vless://draft-node-uri');

    // Switch back to Step 4 and verify custom profile name is preserved
    fireEvent.click(step4Btn);
    expect(
      (screen.getByTestId('onboarding-profile-name-input') as HTMLInputElement).value,
    ).toBe('Preserved Custom Profile');

    // Configure Later invokes onDismissForLater
    fireEvent.click(screen.getByRole('button', { name: '稍后自行配置' }));
    expect(onDismissForLater).toHaveBeenCalledTimes(1);
  });

  it('Step 4 retry unlock: unlocks form controls when egress fails, allows switching proxy node & clicking mode card, and calls updateProfile + verifyProfileEgress on retry', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const initialProxies = await api.importProxyContent({
      sourceName: 'Retry Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u:p@us-broken.isp.example.net:1080#Broken-US-Node',
        'socks5://u:p@sg-healthy.isp.example.net:1080#Healthy-SG-Node',
      ].join('\n'),
    });

    const brokenNode = initialProxies.nodes[0]!;
    const healthyNode = initialProxies.nodes[1]!;

    const createProfileSpy = vi.spyOn(api, 'createProfile');
    const realUpdateProfile = api.updateProfile.bind(api);
    const realVerify = api.verifyProfileEgress.bind(api);
    const callOrder: string[] = [];
    let verifyAttempt = 0;

    const updateProfileSpy = vi
      .spyOn(api, 'updateProfile')
      .mockImplementation(async (input) => {
        callOrder.push('updateProfile');
        return realUpdateProfile(input);
      });

    vi.spyOn(api, 'verifyProfileEgress').mockImplementation(async (profileId: string) => {
      verifyAttempt += 1;
      callOrder.push(`verifyProfileEgress:${verifyAttempt}`);
      if (verifyAttempt === 1) {
        return {
          ok: false,
          exitIp: null,
          countryCode: null,
          countryName: null,
          city: null,
          asn: null,
          timezone: null,
          alignedLocale: null,
          alignedBrowserLang: null,
          latencyMs: null,
          checkedAt: new Date().toISOString(),
          error: 'SOCKS5 upstream connection refused',
        };
      }
      return realVerify(profileId);
    });

    const onProfileCreated = vi.fn();
    render(
      <WizardHarness
        api={api}
        initialProxies={initialProxies}
        onProfileCreated={onProfileCreated}
      />,
    );

    const nav = screen.getByRole('navigation', { name: '配置步骤' });
    fireEvent.click(within(nav).getByRole('button', { name: /4\. 创建环境/ }));

    // Clicking anywhere on the mode card (e.g. its badge/container) selects its radio option
    const webModeCard = await screen.findByTestId('onboarding-mode-card-web');
    fireEvent.click(within(webModeCard).getByText('全平台即开即用'));
    const webRadio = screen.getByLabelText(
      /独立反关联窗口（claude\.ai 网页端 · 零虚拟化依赖）/i,
    ) as HTMLInputElement;
    expect(webRadio.checked).toBe(true);

    // 1st attempt: creates profile bound to brokenNode -> egress verification fails
    fireEvent.click(screen.getByTestId('onboarding-create-verify-btn'));

    const errAlert = await screen.findByRole('alert');
    expect(errAlert.textContent).toContain('SOCKS5 upstream connection refused');
    expect(createProfileSpy).toHaveBeenCalledTimes(1);
    expect(onProfileCreated).toHaveBeenCalledTimes(1);
    const createdId = onProfileCreated.mock.calls[0]![0].id as string;
    expect(createProfileSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        proxyTargetId: brokenNode.id,
      }),
    );

    // Controls MUST remain unlocked so user is not trapped on the broken proxy node
    const nameInput = screen.getByTestId('onboarding-profile-name-input') as HTMLInputElement;
    const proxySelect = screen.getByTestId('onboarding-proxy-select') as HTMLSelectElement;
    const retryBtn = screen.getByTestId('onboarding-create-verify-btn') as HTMLButtonElement;
    expect(nameInput.disabled).toBe(false);
    expect(webRadio.disabled).toBe(false);
    expect(proxySelect.disabled).toBe(false);
    expect(retryBtn.textContent).toContain('重新核验出口 IP');

    // User switches proxy node in <select> to healthyNode and renames profile, then clicks retry
    fireEvent.change(nameInput, { target: { value: 'Claude 新加坡主力环境' } });
    fireEvent.change(proxySelect, { target: { value: healthyNode.id } });
    fireEvent.click(retryBtn);

    const verifiedCard = await screen.findByTestId('onboarding-verified-card');
    expect(createProfileSpy).toHaveBeenCalledTimes(1);
    expect(updateProfileSpy).toHaveBeenCalledTimes(1);
    expect(updateProfileSpy).toHaveBeenCalledWith({
      id: createdId,
      name: 'Claude 新加坡主力环境',
      runtimeMode: 'preview-sandbox',
      proxyMode: 'node',
      proxyTargetId: healthyNode.id,
      expectedCountryCode: '',
    });
    expect(callOrder).toEqual([
      'verifyProfileEgress:1',
      'updateProfile',
      'verifyProfileEgress:2',
    ]);
    expect(verifiedCard.textContent).toMatch(/「Claude 新加坡主力环境」创建并核验通过/);
    expect(verifiedCard.textContent).toMatch(/出口 IP: 138\.75\.214\.88 \(SG\)/);
    expect(verifiedCard.textContent).toMatch(/锁定时区: Asia\/Singapore/);
  });

  it('Step 3: persists dirty translation settings on stepper pill click, aborts navigation on IPC failure with clean error, and tracks hasOpenAiApiKey separately from hasDeepseekApiKey', async () => {
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const realUpdateTx = api.updateTranslationSettings.bind(api);
    let failNextSave = true;
    const updateTxSpy = vi
      .spyOn(api, 'updateTranslationSettings')
      .mockImplementation(async (input) => {
        if (failNextSave) {
          failNextSave = false;
          throw new Error(
            "Error invoking remote method 'claudedeck:updateTranslationSettings': Error: SecretVault temporarily locked",
          );
        }
        return realUpdateTx(input);
      });

    render(<WizardHarness api={api} />);

    const nav = screen.getByRole('navigation', { name: '配置步骤' });
    const step3Btn = within(nav).getByRole('button', { name: /3\. 双向翻译/ });
    const step4Btn = within(nav).getByRole('button', { name: /4\. 创建环境/ });

    fireEvent.click(step3Btn);
    await screen.findByText('免 Key 双端点翻译已内置就绪');

    // Select OpenAI channel and enter API key
    const channelSelect = screen.getByLabelText('翻译引擎渠道');
    fireEvent.change(channelSelect, { target: { value: 'openai' } });

    const openAiKeyInput = (await screen.findByLabelText(
      /OpenAI API Key/i,
    )) as HTMLInputElement;
    expect(openAiKeyInput.placeholder).toBe('sk-...');
    fireEvent.change(openAiKeyInput, { target: { value: 'sk-openai-live-key-789' } });

    // Clicking Step 4 pill while dirty attempts save -> first attempt fails -> must stay on Step 3 and strip IPC prefix
    fireEvent.click(step4Btn);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toBe('SecretVault temporarily locked');
    expect(alert.textContent).not.toContain('Error invoking remote method');
    expect(step3Btn.getAttribute('aria-current')).toBe('step');
    expect(screen.queryByTestId('onboarding-profile-name-input')).toBeNull();

    // Clicking Step 4 pill again succeeds and transitions to Step 4
    fireEvent.click(step4Btn);
    await waitFor(() => {
      expect(step4Btn.getAttribute('aria-current')).toBe('step');
    });
    expect(updateTxSpy).toHaveBeenCalledTimes(2);

    // Return to Step 3 to verify hasOpenAiApiKey is true while hasDeepseekApiKey remains false
    fireEvent.click(step3Btn);
    const savedOpenAiInput = (await screen.findByLabelText(
      /OpenAI API Key/i,
    )) as HTMLInputElement;
    expect(savedOpenAiInput.placeholder).toBe('已加密保存（留空保持不变）');

    fireEvent.change(screen.getByLabelText('翻译引擎渠道'), { target: { value: 'deepseek' } });
    const deepseekInput = (await screen.findByLabelText(
      /DeepSeek API Key/i,
    )) as HTMLInputElement;
    expect(deepseekInput.placeholder).toBe('sk-...');
  });

  it('redacts host home directory paths in UI badges and normalizes bare version strings without double-v', async () => {
    expect(redactDisplayHomePath('/Users/alice/Library/Application Support/Claude-VM/lima')).toBe(
      '~/Library/Application Support/Claude-VM/lima',
    );
    expect(redactDisplayHomePath('/home/bob/.config/mihomo/config.yaml')).toBe(
      '~/.config/mihomo/config.yaml',
    );
    expect(redactDisplayHomePath('C:\\Users\\charlie\\AppData\\Roaming\\Clash\\work.yaml')).toBe(
      '~\\AppData\\Roaming\\Clash\\work.yaml',
    );

    const baseApi = getBridgeApi({ DEV: false, MODE: 'test' });
    const customApi: ClaudeDeckBridgeApi = {
      ...baseApi,
      getHostRuntimeCapabilities: vi.fn(
        async (): Promise<HostRuntimeCapabilities> => ({
          platform: 'darwin',
          arch: 'arm64',
          hasLimactl: true,
          limactlPath:
            '/Users/topsecretuser/Library/Application Support/Claude-VM/lima/bin/limactl',
          hasDocker: false,
          dockerPath: null,
          hasMihomo: true,
          mihomoPath: '/home/linuxsecret/.local/bin/mihomo',
          hasNativeNetns: false,
          hasWsl: false,
          supportsNativeIsolatedWindow: true,
          recommendedMode: 'local-vm',
        }),
      ),
      getLimaInstallInfo: vi.fn(
        async (): Promise<LimaInstallInfo> => ({
          installed: true,
          binaryPath:
            '/Users/topsecretuser/Library/Application Support/Claude-VM/lima/bin/limactl',
          managedInstallSupported: true,
          platform: 'darwin',
          arch: 'arm64',
          pinnedVersion: '2.3.0',
          recommendedAssetName: 'lima-2.3.0-Darwin-arm64.tar.gz',
          recommendedReleaseUrl: 'https://github.com/lima-vm/lima/releases',
          targetInstallDir: '/Users/topsecretuser/Library/Application Support/Claude-VM/lima',
          brewCommand: 'brew install lima',
          baseVmName: 'claudedeck-base',
          baseVmStatus: 'stopped',
        }),
      ),
      getMihomoInstallInfo: vi.fn(
        async (): Promise<MihomoInstallInfo> => ({
          installed: true,
          binaryPath: '/home/linuxsecret/.local/bin/mihomo',
          platform: 'linux',
          arch: 'x64',
          recommendedAssetName: 'mihomo-linux-amd64.gz',
          recommendedReleaseUrl: 'https://github.com/MetaCubeX/mihomo/releases',
          targetInstallPath: '/home/linuxsecret/.local/bin/mihomo',
          brewCommand: null,
        }),
      ),
      discoverLocalProxyClients: vi.fn(
        async (): Promise<LocalProxyClientDiscovery[]> => [
          {
            id: 'win-clash',
            clientName: 'Clash Verge',
            profileName: 'Main',
            configPath: 'C:\\Users\\winsecret\\AppData\\Roaming\\io.github.clash\\work.yaml',
            format: 'clash-yaml',
            importable: true,
            estimatedNodeCount: 2,
            reason: null,
          },
        ],
      ),
    };

    render(<WizardHarness api={customApi} />);

    expect(
      await screen.findByText('~/Library/Application Support/Claude-VM/lima/bin/limactl'),
    ).toBeTruthy();
    expect(document.body.textContent).not.toContain('topsecretuser');
    expect(document.body.textContent).not.toContain('vv2.3.0');

    // Navigate to Step 2 and check Mihomo binaryPath & client.configPath redaction
    fireEvent.click(screen.getByRole('button', { name: '下一步' }));
    expect(await screen.findByText('~/.local/bin/mihomo')).toBeTruthy();
    expect(document.body.textContent).not.toContain('linuxsecret');

    fireEvent.click(screen.getByTestId('onboarding-discover-proxies-btn'));
    expect(
      await screen.findByText('~\\AppData\\Roaming\\io.github.clash\\work.yaml'),
    ).toBeTruthy();
    expect(document.body.textContent).not.toContain('winsecret');
  });
});

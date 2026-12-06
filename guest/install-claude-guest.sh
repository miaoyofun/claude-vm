#!/usr/bin/env bash
# ClaudeDeck Debian 13 (Trixie) Base Guest Image Provisioning Script
#
# Installs isolated networking/firewall tools, headless Xvnc, Chromium, PulseAudio,
# official @anthropic-ai/claude-code CLI, and configures Anthropic's official Linux
# APT repository for claude-desktop.
#
# When invoked with --prepare-template (or --prepare-template-only), truncates
# /etc/machine-id to 0 bytes and removes /var/lib/dbus/machine-id so cloned base
# images NEVER share a persistent machine-id across profiles.

set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

PREPARE_TEMPLATE=0
PREPARE_TEMPLATE_ONLY=0
COMPACT_CACHES_ONLY=0
ENSURE_CLAUDE_DESKTOP_ONLY=0
SKIP_CLAUDE_DESKTOP_APT=0

ANTHROPIC_APT_KEY_URL="${ANTHROPIC_APT_KEY_URL:-https://downloads.claude.ai/claude-desktop/key.asc}"
ANTHROPIC_APT_REPO_URL="${ANTHROPIC_APT_REPO_URL:-https://downloads.claude.ai/claude-desktop/apt/stable}"
ANTHROPIC_KEYRING_PATH="/etc/apt/keyrings/anthropic.gpg"
ANTHROPIC_SOURCES_PATH="/etc/apt/sources.list.d/anthropic.sources"

usage() {
  cat <<'EOF'
Usage: install-claude-guest.sh [options]

Options:
  --prepare-template         Provision guest packages and seal base image as a
                             golden template (truncates /etc/machine-id to 0 bytes
                             and removes /var/lib/dbus/machine-id).
  --prepare-template-only    Only perform golden-image template cleanup (no apt/npm).
  --compact-caches           Purge guest APT/npm/journal caches, fstrim disk, write
                             /etc/claude-vm/guest-cache-compacted, and exit 0.
  --ensure-claude-desktop    Ensure procps, libglib2.0-bin, and claude-desktop APT
                             package are installed (re-verifies even when
                             /etc/claude-vm/guest-provisioned already exists).
  --skip-claude-desktop-apt  Skip configuring Anthropic Linux APT repository and
                             installing claude-desktop (CLI + base packages only).
  -h, --help                 Show this help message.

Environment overrides:
  ANTHROPIC_APT_KEY_URL      Official Anthropic APT GPG key URL
  ANTHROPIC_APT_REPO_URL     Official Anthropic Linux APT repository base URL
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prepare-template)
      PREPARE_TEMPLATE=1
      shift
      ;;
    --prepare-template-only)
      PREPARE_TEMPLATE=1
      PREPARE_TEMPLATE_ONLY=1
      shift
      ;;
    --compact-caches)
      COMPACT_CACHES_ONLY=1
      shift
      ;;
    --ensure-claude-desktop)
      ENSURE_CLAUDE_DESKTOP_ONLY=1
      shift
      ;;
    --skip-claude-desktop-apt)
      SKIP_CLAUDE_DESKTOP_APT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

validate_https_url() {
  local var_name="$1"
  local url_val="$2"
  if [[ ! "${url_val}" =~ ^https://[A-Za-z0-9._:/-]+$ ]]; then
    echo "Error: invalid ${var_name} '${url_val}' (must match ^https://[A-Za-z0-9._:/-]+$)" >&2
    exit 2
  fi
}

if [[ "${PREPARE_TEMPLATE_ONLY}" -eq 0 && "${COMPACT_CACHES_ONLY}" -eq 0 && "${SKIP_CLAUDE_DESKTOP_APT}" -eq 0 ]]; then
  validate_https_url "ANTHROPIC_APT_KEY_URL" "${ANTHROPIC_APT_KEY_URL}"
  validate_https_url "ANTHROPIC_APT_REPO_URL" "${ANTHROPIC_APT_REPO_URL}"
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: install-claude-guest.sh must be run as root inside the Debian 13 guest." >&2
  exit 1
fi

configure_apt_clean_policy() {
  install -d -m 0755 /etc/apt/apt.conf.d
  printf 'APT::Keep-Downloaded-Packages "false";\n' > /etc/apt/apt.conf.d/99-claudedeck-clean
  chmod 0644 /etc/apt/apt.conf.d/99-claudedeck-clean
}

cleanup_guest_caches() {
  echo "[claudedeck-guest] Purging APT, npm, and journal caches and trimming filesystem..."
  apt-get autoremove -y >/dev/null 2>&1 || true
  apt-get clean >/dev/null 2>&1 || true
  rm -rf /var/cache/apt/archives/*.deb /var/cache/apt/archives/partial/* /var/lib/apt/lists/*
  npm cache clean --force >/dev/null 2>&1 || true
  rm -rf /root/.npm /root/.cache
  journalctl --vacuum-size=16M >/dev/null 2>&1 || true
  sync && (fstrim -av >/dev/null 2>&1 || true)
}

if [[ "${COMPACT_CACHES_ONLY}" -eq 1 ]]; then
  configure_apt_clean_policy
  cleanup_guest_caches
  install -d -m 0755 /etc/claude-vm
  printf 'v2\n' > /etc/claude-vm/guest-cache-compacted
  chmod 0644 /etc/claude-vm/guest-cache-compacted
  echo "[claudedeck-guest] Guest cache compaction complete."
  exit 0
fi

install_base_packages() {
  echo "[claudedeck-guest] Updating APT index and installing Debian 13 isolation packages..."
  configure_apt_clean_policy
  apt-get update

  apt-get install -y --no-install-recommends \
    nftables \
    iproute2 \
    procps \
    libglib2.0-bin \
    socat \
    tini \
    bindfs \
    fuse3 \
    tigervnc-standalone-server \
    tigervnc-tools \
    xauth \
    openbox \
    xterm \
    x11-xserver-utils \
    xclip \
    xdg-utils \
    fcitx5 \
    fcitx5-pinyin \
    fcitx5-frontend-gtk3 \
    fcitx5-module-punctuation \
    fonts-noto-core \
    fonts-noto-cjk \
    fonts-dejavu-core \
    chromium \
    pulseaudio \
    pulseaudio-utils \
    dbus-x11 \
    gnome-keyring \
    ca-certificates \
    curl \
    gnupg \
    jq \
    python3 \
    nodejs \
    npm \
    locales \
    tzdata

  # Pre-generate supported English UTF-8 locales and opt-in zh_CN.UTF-8 used by per-profile geo alignment
  if [[ -f /etc/locale.gen ]]; then
    local supported_locales=(
      "en_US.UTF-8"
      "en_GB.UTF-8"
      "en_CA.UTF-8"
      "en_AU.UTF-8"
      "en_SG.UTF-8"
      "en_IE.UTF-8"
      "en_NZ.UTF-8"
      "zh_CN.UTF-8"
    )
    local loc loc_escaped
    for loc in "${supported_locales[@]}"; do
      loc_escaped="${loc//./\\.}"
      if grep -Eq "^#?[[:space:]]*${loc_escaped}[[:space:]]+UTF-8" /etc/locale.gen; then
        sed -i -E "s|^#?[[:space:]]*(${loc_escaped}[[:space:]]+UTF-8)|\1|" /etc/locale.gen
      else
        printf '%s UTF-8\n' "${loc}" >> /etc/locale.gen
      fi
    done
    locale-gen
  fi
}

install_claude_code_cli() {
  echo "[claudedeck-guest] Installing official @anthropic-ai/claude-code CLI via npm..."
  if ! command -v npm >/dev/null 2>&1; then
    echo "Error: npm is required to install @anthropic-ai/claude-code." >&2
    exit 1
  fi
  npm install -g --no-audit --no-fund @anthropic-ai/claude-code
}

configure_anthropic_desktop_apt_repo() {
  validate_https_url "ANTHROPIC_APT_KEY_URL" "${ANTHROPIC_APT_KEY_URL}"
  validate_https_url "ANTHROPIC_APT_REPO_URL" "${ANTHROPIC_APT_REPO_URL}"
  echo "[claudedeck-guest] Configuring Anthropic official Linux APT repository for claude-desktop..."
  # Official Anthropic Linux APT repository setup (DEB822 format + signed-by keyring):
  #   1. Download and dearmor Anthropic's signing key into /etc/apt/keyrings/anthropic.gpg
  #   2. Write /etc/apt/sources.list.d/anthropic.sources pinned to Signed-By
  #   3. Install the `claude-desktop` package via apt-get
  install -d -m 0755 /etc/apt/keyrings
  rm -f "${ANTHROPIC_SOURCES_PATH}.disabled"

  local arch
  arch="$(dpkg --print-architecture)"

  local tmp_key
  tmp_key="$(mktemp)"
  trap "rm -f -- $(printf '%q' "${tmp_key}"); trap - RETURN" RETURN

  if curl --proto '=https' --tlsv1.2 -fsSL "${ANTHROPIC_APT_KEY_URL}" -o "${tmp_key}" && \
     gpg --batch --yes --dearmor -o "${ANTHROPIC_KEYRING_PATH}" "${tmp_key}"; then
    rm -f -- "${tmp_key}"
    chmod 0644 "${ANTHROPIC_KEYRING_PATH}"

    cat > "${ANTHROPIC_SOURCES_PATH}" <<EOF
Types: deb
URIs: ${ANTHROPIC_APT_REPO_URL}
Suites: stable
Components: main
Architectures: ${arch}
Signed-By: ${ANTHROPIC_KEYRING_PATH}
EOF
    chmod 0644 "${ANTHROPIC_SOURCES_PATH}"

    if apt-get update && apt-get install -y --no-install-recommends claude-desktop; then
      install -d -m 0755 /etc/claude-vm
      printf 'v1\n' > /etc/claude-vm/claude-desktop-installed
      chmod 0644 /etc/claude-vm/claude-desktop-installed
      echo "[claudedeck-guest] Installed claude-desktop from Anthropic official Linux APT repository."
    else
      echo "[claudedeck-guest] Warning: claude-desktop APT install did not complete for arch '${arch}'." >&2
      mv -f "${ANTHROPIC_SOURCES_PATH}" "${ANTHROPIC_SOURCES_PATH}.disabled"
      echo "[claudedeck-guest] Disabled broken repo config at ${ANTHROPIC_SOURCES_PATH}.disabled; verify ANTHROPIC_APT_REPO_URL or install manually." >&2
    fi
  else
    rm -f -- "${tmp_key}" "${ANTHROPIC_KEYRING_PATH}"
    echo "[claudedeck-guest] Warning: unable to fetch or dearmor Anthropic APT signing key from ${ANTHROPIC_APT_KEY_URL}." >&2
    echo "[claudedeck-guest] Writing documented template at ${ANTHROPIC_SOURCES_PATH}.disabled for manual enablement." >&2
    cat > "${ANTHROPIC_SOURCES_PATH}.disabled" <<EOF
# Official Anthropic Linux APT repository for claude-desktop
# Once ${ANTHROPIC_KEYRING_PATH} is installed, rename this file to:
#   ${ANTHROPIC_SOURCES_PATH}
# and run: apt-get update && apt-get install -y claude-desktop
Types: deb
URIs: ${ANTHROPIC_APT_REPO_URL}
Suites: stable
Components: main
Architectures: ${arch}
Signed-By: ${ANTHROPIC_KEYRING_PATH}
EOF
    chmod 0644 "${ANTHROPIC_SOURCES_PATH}.disabled"
  fi
}

setup_claudedeck_guest_layout() {
  echo "[claudedeck-guest] Preparing /opt/claudedeck/guest and /var/lib/claudedeck..."
  install -d -m 0755 /opt/claudedeck/guest /var/lib/claudedeck /workspace /workspace/projects

  local script_dir
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "${script_dir}/profile-netns-init.sh" ]]; then
    install -m 0755 "${script_dir}/profile-netns-init.sh" /opt/claudedeck/guest/profile-netns-init.sh
  fi
}

clean_temp_dir_preserving_self() {
  local root_dir="$1"
  local self_path="$2"
  local self_dir="$3"
  [[ -d "${root_dir}" ]] || return 0
  local canon_root entry
  canon_root="$(cd -- "${root_dir}" 2>/dev/null && pwd -P || printf '%s' "${root_dir}")"
  while IFS= read -r -d '' entry; do
    if [[ ! -L "${entry}" ]]; then
      if [[ "${entry}" == "${self_path}" || "${entry}" == "${self_dir}" ]]; then
        continue
      fi
      if [[ "${self_dir}" == "${entry}/"* ]]; then
        clean_temp_dir_preserving_self "${entry}" "${self_path}" "${self_dir}"
        continue
      fi
    fi
    rm -rf --one-file-system -- "${entry}"
  done < <(find "${canon_root}" -mindepth 1 -maxdepth 1 -print0)
}

prepare_golden_template() {
  echo "[claudedeck-guest] Sealing base image template (stripping machine-id & host caches)..."

  # Truncate /etc/machine-id to 0 bytes so systemd/profiles NEVER inherit a cloned machine-id
  if [[ -e /etc/machine-id ]]; then
    truncate -s 0 /etc/machine-id
    chmod 0444 /etc/machine-id
  else
    : > /etc/machine-id
    chmod 0444 /etc/machine-id
  fi

  # Remove D-Bus cached machine-id so cloned VMs/profiles never share a static D-Bus ID
  rm -f /var/lib/dbus/machine-id

  # Remove volatile host keys, caches, and histories so base image stays clean
  rm -f /etc/ssh/ssh_host_*
  rm -f /root/.bash_history

  local script_dir script_path
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  script_path="${script_dir}/$(basename -- "${BASH_SOURCE[0]}")"
  clean_temp_dir_preserving_self /tmp "${script_path}" "${script_dir}"
  clean_temp_dir_preserving_self /var/tmp "${script_path}" "${script_dir}"

  cleanup_guest_caches

  echo "[claudedeck-guest] Template sealed: /etc/machine-id is 0 bytes and /var/lib/dbus/machine-id removed."
}

if [[ "${ENSURE_CLAUDE_DESKTOP_ONLY}" -eq 1 ]]; then
  configure_apt_clean_policy
  NEED_BASE_TOOLS=0
  if ! command -v ps >/dev/null 2>&1 || ! command -v pgrep >/dev/null 2>&1 || ! command -v gio >/dev/null 2>&1; then
    NEED_BASE_TOOLS=1
  fi
  NEED_DESKTOP=0
  if [[ "${SKIP_CLAUDE_DESKTOP_APT}" -eq 0 ]] && ! command -v claude-desktop >/dev/null 2>&1; then
    NEED_DESKTOP=1
  fi
  if [[ "${NEED_BASE_TOOLS}" -eq 1 ]]; then
    apt-get update
    apt-get install -y --no-install-recommends procps libglib2.0-bin
  fi
  if [[ "${NEED_DESKTOP}" -eq 1 ]]; then
    configure_anthropic_desktop_apt_repo
  fi
  if [[ "${NEED_BASE_TOOLS}" -eq 1 || "${NEED_DESKTOP}" -eq 1 ]]; then
    cleanup_guest_caches
  fi
  if [[ -d /run ]]; then
    install -d -m 0700 -o root -g root /run/claudedeck
    : > /run/claudedeck/.claude-desktop-ensured
    chmod 0600 /run/claudedeck/.claude-desktop-ensured
  fi
  echo "[claudedeck-guest] Ensure claude-desktop check complete."
  exit 0
fi

if [[ "${PREPARE_TEMPLATE_ONLY}" -eq 0 ]]; then
  install_base_packages
  install_claude_code_cli
  if [[ "${SKIP_CLAUDE_DESKTOP_APT}" -eq 0 ]] && ! command -v claude-desktop >/dev/null 2>&1; then
    configure_anthropic_desktop_apt_repo
  fi
  setup_claudedeck_guest_layout
  cleanup_guest_caches
fi

if [[ "${PREPARE_TEMPLATE}" -eq 1 ]]; then
  prepare_golden_template
fi

if [[ -d /run && "${PREPARE_TEMPLATE}" -eq 0 ]]; then
  install -d -m 0700 -o root -g root /run/claudedeck
  : > /run/claudedeck/.claude-desktop-ensured
  chmod 0600 /run/claudedeck/.claude-desktop-ensured
fi

install -d -m 0755 /etc/claude-vm \
  && printf 'v1\n' > /etc/claude-vm/guest-provisioned && chmod 0644 /etc/claude-vm/guest-provisioned \
  && printf 'v2\n' > /etc/claude-vm/guest-cache-compacted && chmod 0644 /etc/claude-vm/guest-cache-compacted

echo "[claudedeck-guest] Provisioning complete."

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
CHECK_VERSIONS_ONLY=0
UPGRADE_CLAUDE_ONLY=0
NO_DESKTOP=0
NO_CODE=0
PROXY_URL=""
PROXY_URL_SET=0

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
  --check-versions           Print JSON version summary for claude-desktop and
                             @anthropic-ai/claude-code and exit 0.
  --upgrade-claude           Upgrade @anthropic-ai/claude-code and/or claude-desktop
                             in-place even when already provisioned.
  --no-desktop               Skip claude-desktop package operations.
  --no-code                  Skip @anthropic-ai/claude-code npm operations.
  --proxy-url <url>          Route curl, apt-get, and npm strictly via HTTP(S) proxy
                             in process memory (^https?://[A-Za-z0-9._:-]+$).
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
    --check-versions)
      CHECK_VERSIONS_ONLY=1
      shift
      ;;
    --upgrade-claude)
      UPGRADE_CLAUDE_ONLY=1
      shift
      ;;
    --no-desktop)
      NO_DESKTOP=1
      SKIP_CLAUDE_DESKTOP_APT=1
      shift
      ;;
    --no-code)
      NO_CODE=1
      shift
      ;;
    --proxy-url)
      if [[ $# -lt 2 ]]; then
        echo "Error: --proxy-url requires a URL argument" >&2
        exit 2
      fi
      PROXY_URL="$2"
      PROXY_URL_SET=1
      shift 2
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

validate_proxy_url() {
  local url_val="$1"
  if [[ ! "${url_val}" =~ ^https?://[A-Za-z0-9._:-]+$ ]]; then
    echo "Error: invalid --proxy-url '${url_val}' (must match ^https?://[A-Za-z0-9._:-]+$)" >&2
    exit 2
  fi
}

if [[ "${PROXY_URL_SET}" -eq 1 ]]; then
  validate_proxy_url "${PROXY_URL}"
  export HTTP_PROXY="${PROXY_URL}"
  export HTTPS_PROXY="${PROXY_URL}"
  export ALL_PROXY="${PROXY_URL}"
  export http_proxy="${PROXY_URL}"
  export https_proxy="${PROXY_URL}"
  export all_proxy="${PROXY_URL}"
fi

print_guest_versions_json() {
  local desktop_ver=""
  local code_installed_ver=""
  local code_latest_ver=""

  if [[ "${NO_DESKTOP}" -eq 0 ]]; then
    if command -v dpkg-query >/dev/null 2>&1; then
      local dpkg_status=""
      dpkg_status="$(dpkg-query -W -f='${db:Status-Abbrev}' claude-desktop 2>/dev/null || true)"
      if [[ "${dpkg_status}" == ii* ]]; then
        desktop_ver="$(dpkg-query -W -f='${Version}' claude-desktop 2>/dev/null || true)"
      fi
    fi
    if [[ -z "${desktop_ver}" ]] && command -v claude-desktop >/dev/null 2>&1; then
      desktop_ver="$(claude-desktop --version 2>/dev/null | head -n 1 | tr -d '\r' || true)"
    fi
  fi

  if [[ "${NO_CODE}" -eq 0 ]]; then
    if command -v npm >/dev/null 2>&1; then
      local npm_root=""
      npm_root="$(npm root -g 2>/dev/null || true)"
      if [[ -n "${npm_root}" && -f "${npm_root}/@anthropic-ai/claude-code/package.json" ]]; then
        if command -v jq >/dev/null 2>&1; then
          code_installed_ver="$(jq -r '.version // empty' "${npm_root}/@anthropic-ai/claude-code/package.json" 2>/dev/null || true)"
        elif command -v python3 >/dev/null 2>&1; then
          code_installed_ver="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], "r", encoding="utf-8")).get("version") or "")' "${npm_root}/@anthropic-ai/claude-code/package.json" 2>/dev/null || true)"
        fi
      fi
    fi
    if [[ -z "${code_installed_ver}" ]] && command -v claude >/dev/null 2>&1; then
      local raw_claude_ver=""
      raw_claude_ver="$(claude --version 2>/dev/null | head -n 1 | tr -d '\r' || true)"
      if [[ "${raw_claude_ver}" =~ ([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?) ]]; then
        code_installed_ver="${BASH_REMATCH[1]}"
      fi
    fi

    if [[ "${PROXY_URL_SET}" -eq 1 ]]; then
      if command -v curl >/dev/null 2>&1; then
        local reg_json=""
        reg_json="$(curl --proto '=https' --tlsv1.2 --max-time 12 -fsSL 'https://registry.npmjs.org/@anthropic-ai%2fclaude-code/latest' 2>/dev/null || true)"
        if [[ -n "${reg_json}" ]]; then
          if command -v jq >/dev/null 2>&1; then
            code_latest_ver="$(printf '%s' "${reg_json}" | jq -r '.version // empty' 2>/dev/null || true)"
          elif command -v python3 >/dev/null 2>&1; then
            code_latest_ver="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1]).get("version") or "")' "${reg_json}" 2>/dev/null || true)"
          fi
        fi
      fi
      if [[ -z "${code_latest_ver}" ]] && command -v npm >/dev/null 2>&1; then
        code_latest_ver="$(npm view @anthropic-ai/claude-code version --no-update-notifier 2>/dev/null | head -n 1 | tr -d '\r' || true)"
      fi
    fi
  fi

  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json, sys
d, ci, cl = (x if x else None for x in sys.argv[1:4])
print(json.dumps({"claudeDesktopVersion": d, "claudeCodeInstalledVersion": ci, "claudeCodeLatestVersion": cl}, separators=(",", ":")))' \
      "${desktop_ver}" "${code_installed_ver}" "${code_latest_ver}"
  elif command -v jq >/dev/null 2>&1; then
    jq -cn --arg d "${desktop_ver}" --arg ci "${code_installed_ver}" --arg cl "${code_latest_ver}" \
      '{claudeDesktopVersion: (if $d == "" then null else $d end), claudeCodeInstalledVersion: (if $ci == "" then null else $ci end), claudeCodeLatestVersion: (if $cl == "" then null else $cl end)}'
  else
    local j_d="null" j_ci="null" j_cl="null"
    [[ -n "${desktop_ver}" ]] && j_d="\"${desktop_ver//\"/\\\"}\""
    [[ -n "${code_installed_ver}" ]] && j_ci="\"${code_installed_ver//\"/\\\"}\""
    [[ -n "${code_latest_ver}" ]] && j_cl="\"${code_latest_ver//\"/\\\"}\""
    printf '{"claudeDesktopVersion":%s,"claudeCodeInstalledVersion":%s,"claudeCodeLatestVersion":%s}\n' "${j_d}" "${j_ci}" "${j_cl}"
  fi
}

if [[ "${CHECK_VERSIONS_ONLY}" -eq 1 ]]; then
  print_guest_versions_json
  exit 0
fi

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
    util-linux \
    diffutils \
    socat \
    tini \
    bindfs \
    fuse3 \
    tigervnc-standalone-server \
    tigervnc-tools \
    xauth \
    openbox \
    xterm \
    x11-utils \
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

# Only the installed package can nominate a privileged helper. Never follow
# links or grant setuid to a user-owned, writable, or modified executable.
ensure_desktop_sandbox() {
  if (( SKIP_CLAUDE_DESKTOP_APT || NO_DESKTOP )); then return 0; fi
  local helper
  while IFS= read -r helper; do
    case "${helper}" in
      /usr/lib/*/chrome-sandbox|/opt/*/chrome-sandbox) ;;
      *) continue ;;
    esac
    [[ -f "${helper}" && ! -L "${helper}" ]] || continue
    /usr/bin/python3 -I - "${helper}" <<'SANDBOX_EOF'
import hashlib, os, pathlib, stat, subprocess, sys

path = pathlib.Path(sys.argv[1])
for parent in path.parents:
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
        sys.exit("Unsafe parent of Desktop sandbox helper")

fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd, "rb") as binary:
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid
            or info.st_mode & 0o022 or not info.st_mode & 0o100):
        sys.exit("Unsafe Desktop sandbox helper permissions")
    if info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o4755:
        sys.exit(0)
    sums = subprocess.check_output(
        ["/usr/bin/dpkg-query", "--control-show", "claude-desktop", "md5sums"], text=True)
    digest = hashlib.md5(usedforsecurity=False)
    for chunk in iter(lambda: binary.read(65536), b""):
        digest.update(chunk)
    if f"{digest.hexdigest()}  {path.relative_to('/')}" not in sums.splitlines():
        sys.exit("Desktop sandbox helper differs from installed package")
    os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o4755)
SANDBOX_EOF
  done < <(dpkg-query -L claude-desktop 2>/dev/null)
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

if [[ "${UPGRADE_CLAUDE_ONLY}" -eq 1 ]]; then
  configure_apt_clean_policy
  if [[ "${NO_CODE}" -eq 0 ]]; then
    echo "[claudedeck-guest] Upgrading @anthropic-ai/claude-code CLI to latest..."
    if ! command -v npm >/dev/null 2>&1; then
      echo "Error: npm is required to upgrade @anthropic-ai/claude-code." >&2
      exit 1
    fi
    npm install -g --no-audit --no-fund @anthropic-ai/claude-code@latest
  fi
  if [[ "${NO_DESKTOP}" -eq 0 && "${SKIP_CLAUDE_DESKTOP_APT}" -eq 0 ]]; then
    if [[ -f "${ANTHROPIC_SOURCES_PATH}" && -f "${ANTHROPIC_KEYRING_PATH}" ]]; then
      echo "[claudedeck-guest] Refreshing claude-desktop APT package..."
      apt-get update
      apt-get install -y --only-upgrade --no-install-recommends claude-desktop || \
        apt-get install -y --no-install-recommends claude-desktop
    else
      configure_anthropic_desktop_apt_repo
    fi
    ensure_desktop_sandbox
  fi
  cleanup_guest_caches
  install -d -m 0755 /etc/claude-vm
  printf 'v2\n' > /etc/claude-vm/guest-cache-compacted
  chmod 0644 /etc/claude-vm/guest-cache-compacted
  echo "[claudedeck-guest] Guest Claude package upgrade complete."
  exit 0
fi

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
  ensure_desktop_sandbox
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
  if [[ "${NO_CODE}" -eq 0 ]]; then
    install_claude_code_cli
  fi
  if [[ "${SKIP_CLAUDE_DESKTOP_APT}" -eq 0 ]] && ! command -v claude-desktop >/dev/null 2>&1; then
    configure_anthropic_desktop_apt_repo
  fi
  ensure_desktop_sandbox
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

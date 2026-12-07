#!/usr/bin/env bash
# ClaudeDeck Guest Profile Namespace & Anti-Correlation Bootstrap (Debian 13)
#
# Creates an isolated per-profile Linux network/IPC/UTS/mount/PID namespace inside the
# Debian 13 base VM, loads the fail-closed nftables firewall + DNS :53 DNAT BEFORE
# starting any user process, binds synthetic machine identity + proxy-aligned
# timezone/locale files, runs all guest surfaces under the single isolated non-root
# account WORKSPACE_USER on X11 Xvnc display VNC_DISPLAY (:2) with a 0600 .Xauthority
# cookie, configures a realistic USB PulseAudio sink, intercepts xdg-open/$BROWSER into
# symlink-safe JSONL events for host embedded browser routing, and provides fail-closed
# nsenter wrappers for Claude Code CLI, interactive PTY shell, and loopback/claude:// OAuth relay.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: profile-netns-init.sh --env-file <path-to-bootstrap.env> [--state-dir <path>]

Required plain KEY=VALUE lines in bootstrap.env:
  PROFILE_ID           UUID of the ClaudeDeck profile
  NETNS_NAME           Linux ip-netns identifier (e.g. cd_prof_a1b2c3d4)
  VETH_HOST            Host-side veth interface inside base VM (e.g. vh_a1b2c3d4)
  VETH_GUEST           Namespace-side veth interface (must be eth0)
  GATEWAY_CIDR         Host-side veth CIDR (e.g. 10.200.1.1/30)
  GUEST_CIDR           Namespace-side veth CIDR (e.g. 10.200.1.2/30)
  GUEST_IP             Optional namespace-side IPv4 address (defaults to GUEST_CIDR host IP)
  PROXY_GATEWAY_IP     Dedicated Mihomo bridge IP (e.g. 10.200.1.1)
  PROXY_PORT           Dedicated Mihomo mixed SOCKS5/HTTP port
  DNS_PORT             Dedicated Mihomo DNS listener port
  HOST_PROXY_UPSTREAM  Optional VM-root host gateway IPv4 (e.g. 192.168.5.2 in Lima)
  MAC_ADDRESS          Locally-administered unicast MAC ((octet0 & 0x03) == 0x02)
  GUEST_HOSTNAME       Neutral PC/workstation hostname
  MACHINE_ID           32-hex /etc/machine-id
  TZ_IANA              Verified proxy exit IANA timezone (e.g. America/Los_Angeles)
  POSIX_LOCALE         Locked UTF-8 locale (default: en_US.UTF-8; opt-in: zh_CN.UTF-8)
  BROWSER_LANG         Locked browser BCP-47 tag (default: en-US; opt-in: zh-CN)
  WORKSPACE_USER       Non-reserved Linux account for Claude Desktop & Claude Code
  WORKSPACE_HOME       Home path for WORKSPACE_USER (e.g. /home/dev_ws)
  BROWSER_USER         Distinct Linux account for Chromium auth browser
  BROWSER_HOME         Home path for BROWSER_USER (e.g. /home/web_ops)
  AUDIO_SINK_NAME      PulseAudio sink identifier
  AUDIO_SINK_DESC      USB audio device description
  SCREEN_WIDTH         Virtual display width (e.g. 1920)
  SCREEN_HEIGHT        Virtual display height (e.g. 1080)
  SCREEN_SCALE         Optional HiDPI scale factor 1..3 (defaults to 2 when SCREEN_WIDTH >= 2000)
  WEBGL_POLICY         Optional browser WebGL policy (native | disabled; default: native)
  VNC_DISPLAY          Workspace X11 display (e.g. :2)
  VNC_PORT             Workspace VNC port bound to GUEST_IP (e.g. 5902)
  BROWSER_VNC_DISPLAY  Isolated browser X11 display (e.g. :3)
  BROWSER_VNC_PORT     Isolated browser VNC port bound to GUEST_IP (e.g. 5903)
  NFT_CONF_PATH        Rendered fail-closed nftables.conf path
  CHROMIUM_FLAGS_PATH  Rendered chromium-flags.json path
  PROFILE_STATE_DIR    Per-profile state root inside base VM (e.g. /var/lib/claudedeck/<id>)
EOF
}

ENV_FILE=""
STATE_DIR_OVERRIDE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      if [[ $# -lt 2 ]]; then
        echo "Error: --env-file requires a path argument" >&2
        exit 2
      fi
      ENV_FILE="$2"
      shift 2
      ;;
    --state-dir)
      if [[ $# -lt 2 ]]; then
        echo "Error: --state-dir requires a path argument" >&2
        exit 2
      fi
      STATE_DIR_OVERRIDE="$2"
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

if [[ -z "${ENV_FILE}" || ! -f "${ENV_FILE}" ]]; then
  echo "Error: valid --env-file is required" >&2
  exit 2
fi

PROFILE_ID=""
NETNS_NAME=""
VETH_HOST=""
VETH_GUEST="eth0"
GATEWAY_CIDR=""
GUEST_CIDR=""
GUEST_IP=""
PROXY_GATEWAY_IP=""
PROXY_PORT=""
DNS_PORT=""
HOST_PROXY_UPSTREAM=""
MAC_ADDRESS=""
GUEST_HOSTNAME=""
MACHINE_ID=""
TZ_IANA=""
POSIX_LOCALE="en_US.UTF-8"
BROWSER_LANG="en-US"
WORKSPACE_USER=""
WORKSPACE_HOME=""
BROWSER_USER=""
BROWSER_HOME=""
AUDIO_SINK_NAME=""
AUDIO_SINK_DESC=""
SCREEN_WIDTH=""
SCREEN_HEIGHT=""
SCREEN_SCALE=""
WEBGL_POLICY="native"
VNC_DISPLAY=""
VNC_PORT=""
BROWSER_VNC_DISPLAY=""
BROWSER_VNC_PORT=""
NFT_CONF_PATH=""
CHROMIUM_FLAGS_PATH=""
PROFILE_STATE_DIR=""

# Parse strict plain KEY=VALUE lines without shell evaluation
while IFS='=' read -r key val || [[ -n "${key}" ]]; do
  val="${val%$'\r'}"
  if [[ -z "${key}" || "${key}" =~ ^[[:space:]]*# ]]; then
    continue
  fi
  case "${key}" in
    PROFILE_ID) PROFILE_ID="${val}" ;;
    NETNS_NAME) NETNS_NAME="${val}" ;;
    VETH_HOST) VETH_HOST="${val}" ;;
    VETH_GUEST) VETH_GUEST="${val}" ;;
    GATEWAY_CIDR) GATEWAY_CIDR="${val}" ;;
    GUEST_CIDR) GUEST_CIDR="${val}" ;;
    GUEST_IP) GUEST_IP="${val}" ;;
    PROXY_GATEWAY_IP) PROXY_GATEWAY_IP="${val}" ;;
    PROXY_PORT) PROXY_PORT="${val}" ;;
    DNS_PORT) DNS_PORT="${val}" ;;
    HOST_PROXY_UPSTREAM) HOST_PROXY_UPSTREAM="${val}" ;;
    MAC_ADDRESS) MAC_ADDRESS="${val}" ;;
    GUEST_HOSTNAME) GUEST_HOSTNAME="${val}" ;;
    MACHINE_ID) MACHINE_ID="${val}" ;;
    TZ_IANA) TZ_IANA="${val}" ;;
    POSIX_LOCALE) POSIX_LOCALE="${val}" ;;
    BROWSER_LANG) BROWSER_LANG="${val}" ;;
    WORKSPACE_USER) WORKSPACE_USER="${val}" ;;
    WORKSPACE_HOME) WORKSPACE_HOME="${val}" ;;
    BROWSER_USER) BROWSER_USER="${val}" ;;
    BROWSER_HOME) BROWSER_HOME="${val}" ;;
    AUDIO_SINK_NAME) AUDIO_SINK_NAME="${val}" ;;
    AUDIO_SINK_DESC) AUDIO_SINK_DESC="${val}" ;;
    SCREEN_WIDTH) SCREEN_WIDTH="${val}" ;;
    SCREEN_HEIGHT) SCREEN_HEIGHT="${val}" ;;
    SCREEN_SCALE) SCREEN_SCALE="${val}" ;;
    WEBGL_POLICY) WEBGL_POLICY="${val}" ;;
    VNC_DISPLAY) VNC_DISPLAY="${val}" ;;
    VNC_PORT) VNC_PORT="${val}" ;;
    BROWSER_VNC_DISPLAY) BROWSER_VNC_DISPLAY="${val}" ;;
    BROWSER_VNC_PORT) BROWSER_VNC_PORT="${val}" ;;
    NFT_CONF_PATH) NFT_CONF_PATH="${val}" ;;
    CHROMIUM_FLAGS_PATH) CHROMIUM_FLAGS_PATH="${val}" ;;
    PROFILE_STATE_DIR) PROFILE_STATE_DIR="${val}" ;;
    *)
      echo "Error: unrecognized bootstrap key '${key}'" >&2
      exit 2
      ;;
  esac
done < "${ENV_FILE}"

required_vars=(
  PROFILE_ID
  NETNS_NAME
  VETH_HOST
  VETH_GUEST
  GATEWAY_CIDR
  GUEST_CIDR
  PROXY_GATEWAY_IP
  PROXY_PORT
  DNS_PORT
  MAC_ADDRESS
  GUEST_HOSTNAME
  MACHINE_ID
  TZ_IANA
  POSIX_LOCALE
  BROWSER_LANG
  WORKSPACE_USER
  WORKSPACE_HOME
  AUDIO_SINK_NAME
  AUDIO_SINK_DESC
  SCREEN_WIDTH
  SCREEN_HEIGHT
  VNC_DISPLAY
  VNC_PORT
  NFT_CONF_PATH
  PROFILE_STATE_DIR
)

for var_name in "${required_vars[@]}"; do
  if [[ -z "${!var_name:-}" ]]; then
    echo "Error: missing required bootstrap variable '${var_name}'" >&2
    exit 2
  fi
done

# Apply optional --state-dir override (e.g. native Linux bundle directory)
if [[ -n "${STATE_DIR_OVERRIDE}" ]]; then
  PROFILE_STATE_DIR="${STATE_DIR_OVERRIDE%/}"
  NFT_CONF_PATH="${PROFILE_STATE_DIR}/nftables.conf"
  CHROMIUM_FLAGS_PATH="${PROFILE_STATE_DIR}/chromium-flags.json"
fi

# Derive safe non-colliding defaults if optional guest IP, legacy browser vars, or chromium flags path were omitted
if [[ -z "${BROWSER_USER}" ]]; then
  BROWSER_USER="${WORKSPACE_USER}"
fi
if [[ -z "${BROWSER_HOME}" ]]; then
  BROWSER_HOME="${WORKSPACE_HOME}"
fi
if [[ -z "${GUEST_IP}" ]]; then
  GUEST_IP="${GUEST_CIDR%%/*}"
fi
if [[ -z "${BROWSER_VNC_PORT}" && "${VNC_PORT}" =~ ^[0-9]+$ ]]; then
  BROWSER_VNC_PORT="$((VNC_PORT + 1))"
fi
if [[ -z "${BROWSER_VNC_DISPLAY}" && "${BROWSER_VNC_PORT}" =~ ^[0-9]+$ ]]; then
  BROWSER_VNC_DISPLAY=":$((BROWSER_VNC_PORT - 5900))"
fi
if [[ -z "${SCREEN_SCALE}" ]]; then
  if [[ "${SCREEN_WIDTH}" =~ ^[0-9]+$ ]] && (( SCREEN_WIDTH >= 2000 )); then
    SCREEN_SCALE="2"
  else
    SCREEN_SCALE="1"
  fi
fi
if [[ -z "${CHROMIUM_FLAGS_PATH}" ]]; then
  CHROMIUM_FLAGS_PATH="${PROFILE_STATE_DIR}/chromium-flags.json"
fi

assert_regex() {
  local name="$1"
  local value="$2"
  local pattern="$3"
  if [[ ! "${value}" =~ ${pattern} ]]; then
    echo "Error: invalid value for '${name}'" >&2
    exit 2
  fi
}

assert_regex "PROFILE_ID" "${PROFILE_ID}" '^[0-9a-fA-F-]{8,64}$'
assert_regex "NETNS_NAME" "${NETNS_NAME}" '^[a-zA-Z0-9_-]{3,32}$'
assert_regex "VETH_HOST" "${VETH_HOST}" '^[a-zA-Z0-9_-]{3,15}$'
assert_regex "VETH_GUEST" "${VETH_GUEST}" '^eth0$'
assert_regex "PROXY_GATEWAY_IP" "${PROXY_GATEWAY_IP}" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
assert_regex "GATEWAY_CIDR" "${GATEWAY_CIDR}" '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$'
assert_regex "GUEST_CIDR" "${GUEST_CIDR}" '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$'
assert_regex "GUEST_IP" "${GUEST_IP}" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
if [[ "${GUEST_IP}" != "${GUEST_CIDR%%/*}" ]]; then
  echo "Error: GUEST_IP '${GUEST_IP}' must match host address in GUEST_CIDR '${GUEST_CIDR}'" >&2
  exit 2
fi
if [[ "${GUEST_IP}" == "${PROXY_GATEWAY_IP}" ]]; then
  echo "Error: GUEST_IP must not collide with PROXY_GATEWAY_IP" >&2
  exit 2
fi
assert_regex "PROXY_PORT" "${PROXY_PORT}" '^[0-9]{2,5}$'
assert_regex "DNS_PORT" "${DNS_PORT}" '^[0-9]{2,5}$'
if [[ -n "${HOST_PROXY_UPSTREAM}" ]]; then
  assert_regex "HOST_PROXY_UPSTREAM" "${HOST_PROXY_UPSTREAM}" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
fi
assert_regex "MAC_ADDRESS" "${MAC_ADDRESS}" '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'
assert_regex "GUEST_HOSTNAME" "${GUEST_HOSTNAME}" '^[A-Za-z][A-Za-z0-9-]{1,13}[A-Za-z0-9]$'
assert_regex "MACHINE_ID" "${MACHINE_ID}" '^[0-9a-f]{32}$'
assert_regex "TZ_IANA" "${TZ_IANA}" '^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$'
if [[ "${TZ_IANA}" == *".."* ]]; then
  echo "Error: TZ_IANA must not contain '..'" >&2
  exit 2
fi
assert_regex "POSIX_LOCALE" "${POSIX_LOCALE}" '^(en_[A-Z]{2}|zh_CN)\.UTF-8$'
assert_regex "BROWSER_LANG" "${BROWSER_LANG}" '^(en-[A-Z]{2}|zh-CN)$'
assert_regex "WORKSPACE_USER" "${WORKSPACE_USER}" '^[a-z][a-z0-9_]{2,23}$'
assert_regex "BROWSER_USER" "${BROWSER_USER}" '^[a-z][a-z0-9_]{2,23}$'
assert_regex "WORKSPACE_HOME" "${WORKSPACE_HOME}" '^/home/[a-zA-Z][a-zA-Z0-9._-]{0,62}$'
assert_regex "BROWSER_HOME" "${BROWSER_HOME}" '^/home/[a-zA-Z][a-zA-Z0-9._-]{0,62}$'
assert_regex "AUDIO_SINK_NAME" "${AUDIO_SINK_NAME}" '^[a-z0-9_-]{4,64}$'
assert_regex "AUDIO_SINK_DESC" "${AUDIO_SINK_DESC}" '^[A-Za-z0-9 ._()/-]+$'
assert_regex "SCREEN_WIDTH" "${SCREEN_WIDTH}" '^[0-9]{3,4}$'
assert_regex "SCREEN_HEIGHT" "${SCREEN_HEIGHT}" '^[0-9]{3,4}$'
assert_regex "SCREEN_SCALE" "${SCREEN_SCALE}" '^[1-3]$'
assert_regex "WEBGL_POLICY" "${WEBGL_POLICY}" '^[a-z0-9_-]{3,32}$'
assert_regex "VNC_DISPLAY" "${VNC_DISPLAY}" '^:[0-9]{1,4}$'
assert_regex "VNC_PORT" "${VNC_PORT}" '^[0-9]{4,5}$'
assert_regex "BROWSER_VNC_DISPLAY" "${BROWSER_VNC_DISPLAY}" '^:[0-9]{1,4}$'
assert_regex "BROWSER_VNC_PORT" "${BROWSER_VNC_PORT}" '^[0-9]{4,5}$'
assert_regex "PROFILE_STATE_DIR" "${PROFILE_STATE_DIR}" '^/[A-Za-z0-9._/-]+$'
assert_regex "NFT_CONF_PATH" "${NFT_CONF_PATH}" '^/[A-Za-z0-9._/-]+$'
assert_regex "CHROMIUM_FLAGS_PATH" "${CHROMIUM_FLAGS_PATH}" '^/[A-Za-z0-9._/-]+$'

if [[ "${PROFILE_STATE_DIR}" == *".."* || "${NFT_CONF_PATH}" == *".."* || "${CHROMIUM_FLAGS_PATH}" == *".."* || "${WORKSPACE_HOME}" == *".."* || "${BROWSER_HOME}" == *".."* ]]; then
  echo "Error: path traversal sequences ('..') are forbidden in bootstrap paths" >&2
  exit 2
fi

if [[ "${WORKSPACE_USER}" == "root" || "${BROWSER_USER}" == "root" ]]; then
  echo "Error: guest accounts must not be root" >&2
  exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: profile-netns-init.sh must run as root inside the Debian 13 base VM" >&2
  exit 1
fi

ZONEINFO_PATH="/usr/share/zoneinfo/${TZ_IANA}"
if [[ ! -f "${ZONEINFO_PATH}" ]]; then
  echo "Error: IANA zoneinfo '${ZONEINFO_PATH}' not found; aborting fail-closed" >&2
  exit 1
fi

if [[ ! -f "${NFT_CONF_PATH}" ]]; then
  echo "Error: fail-closed nftables config '${NFT_CONF_PATH}' missing; aborting" >&2
  exit 1
fi

# 1. Create isolated Linux user (plus legacy passive BROWSER_USER if distinct) and lossless per-profile persistent homes
#    Never run recursive ownership changes as root inside user-writable home directories.
#    Disable subordinate UID/GID auto-allocation (-K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0) because
#    Lima's host-mapped user occupies 524288:1073741824 in /etc/subuid, which otherwise exhausts
#    SUB_UID_MIN..524288 after 6 guest users and causes useradd to fail.
if ! id -u "${WORKSPACE_USER}" >/dev/null 2>&1; then
  useradd --no-create-home --home-dir "${WORKSPACE_HOME}" --shell /bin/bash --user-group \
    -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 "${WORKSPACE_USER}"
fi

if [[ "${BROWSER_USER}" != "${WORKSPACE_USER}" ]] && ! id -u "${BROWSER_USER}" >/dev/null 2>&1; then
  useradd --no-create-home --home-dir "${BROWSER_HOME}" --shell /bin/bash --user-group \
    -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 "${BROWSER_USER}"
fi

# 2. Prepare synthetic /etc identity, per-profile homes, root-owned helper bin dir, and geo-aligned time/DNS files
ETC_OVERLAY_DIR="${PROFILE_STATE_DIR}/etc"
RUN_LOG_DIR="${PROFILE_STATE_DIR}/logs"
PROFILE_BIN_DIR="${PROFILE_STATE_DIR}/bin"
PROFILE_AUTH_DIR="${PROFILE_STATE_DIR}/auth"
PROFILE_HOMES_DIR="${PROFILE_STATE_DIR}/homes"
WS_PERSIST_HOME="${PROFILE_HOMES_DIR}/ws"
BR_PERSIST_HOME="${PROFILE_HOMES_DIR}/br"

mkdir -p "${ETC_OVERLAY_DIR}" "${RUN_LOG_DIR}" /workspace/projects
install -d -m 0700 -o root -g root "${PROFILE_BIN_DIR}"
install -d -m 0711 -o root -g root "${PROFILE_AUTH_DIR}" "${PROFILE_HOMES_DIR}"
chmod 0711 "${PROFILE_STATE_DIR}"
if [[ -d /var/lib/claudedeck ]]; then
  chmod 0711 /var/lib/claudedeck
fi
chmod 0755 "${ETC_OVERLAY_DIR}" /workspace /workspace/projects
chmod 0700 "${RUN_LOG_DIR}"

# Lossless per-profile persistent home initialization & seamless legacy /home/<user> migration
# Wipe stale persistent homes on UID mismatch (e.g. Full Identity Reset rotating WORKSPACE_USER while Lima was stopped)
if [[ -d "${WS_PERSIST_HOME}" && "$(stat -c '%u' "${WS_PERSIST_HOME}" 2>/dev/null || echo '')" != "$(id -u "${WORKSPACE_USER}")" ]]; then
  rm -rf --one-file-system -- "${WS_PERSIST_HOME}"
fi
if [[ ! -d "${WS_PERSIST_HOME}" ]]; then
  install -d -m 0700 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "${WS_PERSIST_HOME}"
  if [[ -d "/home/${WORKSPACE_USER}" && ! -L "/home/${WORKSPACE_USER}" ]]; then
    if [[ ! -f "/home/${WORKSPACE_USER}/.claudedeck-migrated-profile" || "$(cat "/home/${WORKSPACE_USER}/.claudedeck-migrated-profile" 2>/dev/null || true)" == "${PROFILE_ID}" ]]; then
      cp -a "/home/${WORKSPACE_USER}/." "${WS_PERSIST_HOME}/" 2>/dev/null || true
      rm -f "${WS_PERSIST_HOME}/.claudedeck-migrated-profile"
      install -m 0600 -o root -g root /dev/null "/home/${WORKSPACE_USER}/.claudedeck-migrated-profile"
      printf '%s\n' "${PROFILE_ID}" > "/home/${WORKSPACE_USER}/.claudedeck-migrated-profile"
      chmod 0600 "/home/${WORKSPACE_USER}/.claudedeck-migrated-profile"
    fi
  elif [[ -d /etc/skel ]]; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WS_PERSIST_HOME}" PATH="/usr/bin:/bin" \
      cp -a /etc/skel/. "${WS_PERSIST_HOME}/" 2>/dev/null || true
  fi
fi
chmod 0700 "${WS_PERSIST_HOME}"
chown -h "${WORKSPACE_USER}:${WORKSPACE_USER}" "${WS_PERSIST_HOME}"

if [[ "${BROWSER_USER}" != "${WORKSPACE_USER}" ]]; then
  if [[ -d "${BR_PERSIST_HOME}" && "$(stat -c '%u' "${BR_PERSIST_HOME}" 2>/dev/null || echo '')" != "$(id -u "${BROWSER_USER}")" ]]; then
    rm -rf --one-file-system -- "${BR_PERSIST_HOME}"
  fi
  if [[ ! -d "${BR_PERSIST_HOME}" ]]; then
    install -d -m 0700 -o "${BROWSER_USER}" -g "${BROWSER_USER}" "${BR_PERSIST_HOME}"
    if [[ -d "/home/${BROWSER_USER}" && ! -L "/home/${BROWSER_USER}" ]]; then
      if [[ ! -f "/home/${BROWSER_USER}/.claudedeck-migrated-profile" || "$(cat "/home/${BROWSER_USER}/.claudedeck-migrated-profile" 2>/dev/null || true)" == "${PROFILE_ID}" ]]; then
        cp -a "/home/${BROWSER_USER}/." "${BR_PERSIST_HOME}/" 2>/dev/null || true
        rm -f "${BR_PERSIST_HOME}/.claudedeck-migrated-profile"
        install -m 0600 -o root -g root /dev/null "/home/${BROWSER_USER}/.claudedeck-migrated-profile"
        printf '%s\n' "${PROFILE_ID}" > "/home/${BROWSER_USER}/.claudedeck-migrated-profile"
        chmod 0600 "/home/${BROWSER_USER}/.claudedeck-migrated-profile"
      fi
    elif [[ -d /etc/skel ]]; then
      runuser -u "${BROWSER_USER}" -- env -i HOME="${BR_PERSIST_HOME}" PATH="/usr/bin:/bin" \
        cp -a /etc/skel/. "${BR_PERSIST_HOME}/" 2>/dev/null || true
    fi
  fi
  chmod 0700 "${BR_PERSIST_HOME}"
  chown -h "${BROWSER_USER}:${BROWSER_USER}" "${BR_PERSIST_HOME}"
fi

# Filtered per-profile /etc/passwd and /etc/group (retains system UIDs/GIDs < 1000 without /home/*,
# nobody/nogroup 65534, and ONLY this profile's WORKSPACE_USER + BROWSER_USER; strips Lima host user & other profiles)
WS_GID_OUTER="$(id -g "${WORKSPACE_USER}")"
BR_GID_OUTER="$(id -g "${BROWSER_USER}")"
awk -F: -v ws="${WORKSPACE_USER}" -v br="${BROWSER_USER}" '
  $1 == ws || $1 == br { print; next }
  $1 == "nobody" || ($3 + 0) == 65534 { print; next }
  ($3 + 0) < 1000 && $6 !~ /^\/home\// && $1 != "lima" { print; next }
' /etc/passwd > "${ETC_OVERLAY_DIR}/passwd"

awk -F: -v ws="${WORKSPACE_USER}" -v br="${BROWSER_USER}" -v wsg="${WS_GID_OUTER}" -v brg="${BR_GID_OUTER}" '
  FILENAME == ARGV[1] { allowed[$1] = 1; next }
  FILENAME == ARGV[2] { all_passwd[$1] = 1; next }
  {
    gid = $3 + 0
    keep = 0
    if ($1 == ws || $1 == br || gid == (wsg + 0) || gid == (brg + 0)) {
      keep = 1
    } else if ($1 == "nogroup" || gid == 65534) {
      keep = 1
    } else if (gid < 1000 && $1 != "lima" && !(($1 in all_passwd) && !($1 in allowed))) {
      keep = 1
    }
    if (!keep) next
    n = split($4, members, ",")
    out_m = ""
    for (i = 1; i <= n; i++) {
      m = members[i]
      if (m != "" && (m in allowed)) {
        out_m = (out_m == "" ? m : out_m "," m)
      }
    }
    print $1 ":" $2 ":" $3 ":" out_m
  }
' "${ETC_OVERLAY_DIR}/passwd" /etc/passwd /etc/group > "${ETC_OVERLAY_DIR}/group"

if [[ -f /etc/subuid ]]; then
  awk -F: -v ws="${WORKSPACE_USER}" -v br="${BROWSER_USER}" '$1 == ws || $1 == br { print }' /etc/subuid > "${ETC_OVERLAY_DIR}/subuid"
else
  : > "${ETC_OVERLAY_DIR}/subuid"
fi
if [[ -f /etc/subgid ]]; then
  awk -F: -v ws="${WORKSPACE_USER}" -v br="${BROWSER_USER}" '$1 == ws || $1 == br { print }' /etc/subgid > "${ETC_OVERLAY_DIR}/subgid"
else
  : > "${ETC_OVERLAY_DIR}/subgid"
fi

printf '%s\n' "${MACHINE_ID}" > "${ETC_OVERLAY_DIR}/machine-id"
printf '%s\n' "${GUEST_HOSTNAME}" > "${ETC_OVERLAY_DIR}/hostname"
printf '%s\n' "${TZ_IANA}" > "${ETC_OVERLAY_DIR}/timezone"
printf '127.0.0.1\tlocalhost\n127.0.1.1\t%s\n' "${GUEST_HOSTNAME}" > "${ETC_OVERLAY_DIR}/hosts"
printf 'nameserver %s\noptions edns0 trust-ad single-request use-vc\n' "${PROXY_GATEWAY_IP}" > "${ETC_OVERLAY_DIR}/resolv.conf"
cp -L "${ZONEINFO_PATH}" "${ETC_OVERLAY_DIR}/localtime"
chmod 0644 \
  "${ETC_OVERLAY_DIR}/passwd" \
  "${ETC_OVERLAY_DIR}/group" \
  "${ETC_OVERLAY_DIR}/subuid" \
  "${ETC_OVERLAY_DIR}/subgid" \
  "${ETC_OVERLAY_DIR}/machine-id" \
  "${ETC_OVERLAY_DIR}/hostname" \
  "${ETC_OVERLAY_DIR}/timezone" \
  "${ETC_OVERLAY_DIR}/hosts" \
  "${ETC_OVERLAY_DIR}/resolv.conf" \
  "${ETC_OVERLAY_DIR}/localtime"

# 3. Tear down any previous namespace/forwarder PIDs for this profile cleanly
#    PIDs are tracked ONLY in tmpfs /run/claudedeck/${PROFILE_ID} (never persistent ${PROFILE_STATE_DIR},
#    where stale PIDs across VM reboots could be recycled to unrelated processes).
RUNTIME_PID_DIR="/run/claudedeck/${PROFILE_ID}"
install -d -m 0700 -o root -g root /run/claudedeck "${RUNTIME_PID_DIR}"
rm -f "${PROFILE_STATE_DIR}"/*.pid

kill_verified_runtime_pid() {
  local target_pid="$1"
  if [[ ! "${target_pid}" =~ ^[0-9]+$ ]] || [[ ! -r "/proc/${target_pid}/cmdline" ]]; then
    return 0
  fi
  local cmdline
  cmdline="$({ tr '\0' ' ' < "/proc/${target_pid}/cmdline"; } 2>/dev/null || true)"
  if [[ -z "${cmdline}" ]]; then
    return 0
  fi
  if [[ ( "${cmdline}" == *"socat"* && ( "${cmdline}" == *"${PROXY_GATEWAY_IP}"* || "${cmdline}" == *"${GUEST_IP}:${VNC_PORT}"* ) ) || \
        ( "${cmdline}" == *"unshare"* && ( "${cmdline}" == *"${PROFILE_ID}"* || "${cmdline}" == *"${PROFILE_STATE_DIR}/"* ) ) || \
        "${cmdline}" == *"${NETNS_NAME}"* ]]; then
    local child_pids cpid
    child_pids="$(pgrep -P "${target_pid}" 2>/dev/null || true)"
    kill -KILL "${target_pid}" 2>/dev/null || true
    pkill -KILL -P "${target_pid}" 2>/dev/null || true
    for cpid in ${child_pids}; do
      if [[ "${cpid}" =~ ^[0-9]+$ ]]; then
        kill -KILL "${cpid}" 2>/dev/null || true
      fi
    done
  fi
}

# Gracefully signal running guest Electron/Chromium processes inside prior netns so SQLite Cookies flush cleanly
if ip netns list | awk '{print $1}' | grep -Fxq "${NETNS_NAME}"; then
  TERM_PIDS=()
  for ns_pid in $(ip netns pids "${NETNS_NAME}" 2>/dev/null || true); do
    if [[ "${ns_pid}" =~ ^[0-9]+$ && -r "/proc/${ns_pid}/cmdline" ]]; then
      ns_cmd="$({ tr '\0' ' ' < "/proc/${ns_pid}/cmdline"; } 2>/dev/null || true)"
      if [[ ( "${ns_cmd}" == *"desktop-session-launch"* ) || \
            ( "${ns_cmd}" == *"claude-desktop"* && "${ns_cmd}" != *"--type="* ) || \
            ( "${ns_cmd}" == *"/usr/bin/chromium"* && "${ns_cmd}" != *"--type="* ) ]]; then
        kill -TERM "${ns_pid}" 2>/dev/null || true
        TERM_PIDS+=("${ns_pid}")
      fi
    fi
  done
  if (( ${#TERM_PIDS[@]} > 0 )); then
    for _ in {1..20}; do
      still_alive=0
      for tp in "${TERM_PIDS[@]}"; do
        if kill -0 "${tp}" 2>/dev/null; then still_alive=1; break; fi
      done
      (( still_alive == 0 )) && break
      sleep 0.1
    done
    sync 2>/dev/null || true
  fi
fi

cleanup_runtime_pid_files() {
  local prev_pid_name prev_pid_file prev_pid
  for prev_pid_name in namespace.pid socat-proxy.pid socat-dns-udp.pid socat-dns-tcp.pid socat-vnc.pid ns-inner.pid; do
    prev_pid_file="${RUNTIME_PID_DIR}/${prev_pid_name}"
    if [[ -f "${prev_pid_file}" ]]; then
      prev_pid="$(cat "${prev_pid_file}" 2>/dev/null || true)"
      kill_verified_runtime_pid "${prev_pid}"
      rm -f "${prev_pid_file}"
    fi
  done
}

cleanup_runtime_pid_files

# Create clean network namespace, attach veth directly inside netns (never colliding with root eth0),
# disable IPv6, and load fail-closed nftables + DNS :53 DNAT
if ip netns list | awk '{print $1}' | grep -Fxq "${NETNS_NAME}"; then
  for ns_pid in $(ip netns pids "${NETNS_NAME}" 2>/dev/null || true); do
    if [[ "${ns_pid}" =~ ^[0-9]+$ ]]; then
      kill -KILL "${ns_pid}" 2>/dev/null || true
    fi
  done
  ip netns del "${NETNS_NAME}" 2>/dev/null || true
fi
if ip link show "${VETH_HOST}" >/dev/null 2>&1; then
  ip link del "${VETH_HOST}" 2>/dev/null || true
fi

# Clear stale Chromium/Electron Singleton* locks in persistent homes after prior netns teardown
# so rotating GUEST_HOSTNAME (Quick Identity Reset) never locks out Claude Desktop
runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WS_PERSIST_HOME}" PATH="/usr/bin:/bin" \
  rm -f \
    "${WS_PERSIST_HOME}/.config/Claude/SingletonLock" \
    "${WS_PERSIST_HOME}/.config/Claude/SingletonSocket" \
    "${WS_PERSIST_HOME}/.config/Claude/SingletonCookie" \
    "${WS_PERSIST_HOME}/.config/chromium-oauth/SingletonLock" \
    "${WS_PERSIST_HOME}/.config/chromium-oauth/SingletonSocket" \
    "${WS_PERSIST_HOME}/.config/chromium-oauth/SingletonCookie" 2>/dev/null || true

NS_BG_PID=""
SOCAT_PROXY_PID=""
SOCAT_DNS_UDP_PID=""
SOCAT_DNS_TCP_PID=""
SOCAT_VNC_PID=""
BOOTSTRAP_CLEANED=0
BOOTSTRAP_COMPLETE=0

cleanup_failed_bootstrap() {
  if (( BOOTSTRAP_CLEANED == 1 )); then
    return 0
  fi
  BOOTSTRAP_CLEANED=1
  local tracked_pid ns_pid
  for tracked_pid in "${NS_BG_PID}" "${SOCAT_PROXY_PID}" "${SOCAT_DNS_UDP_PID}" "${SOCAT_DNS_TCP_PID}" "${SOCAT_VNC_PID}"; do
    if [[ -n "${tracked_pid}" ]]; then
      kill_verified_runtime_pid "${tracked_pid}" || true
    fi
  done
  cleanup_runtime_pid_files || true
  if ip netns list 2>/dev/null | awk '{print $1}' | grep -Fxq "${NETNS_NAME}"; then
    for ns_pid in $(ip netns pids "${NETNS_NAME}" 2>/dev/null || true); do
      if [[ "${ns_pid}" =~ ^[0-9]+$ ]]; then
        kill -KILL "${ns_pid}" 2>/dev/null || true
      fi
    done
    ip netns del "${NETNS_NAME}" 2>/dev/null || true
  fi
  if ip link show "${VETH_HOST}" >/dev/null 2>&1; then
    ip link del "${VETH_HOST}" 2>/dev/null || true
  fi
  rm -f "${PROFILE_AUTH_DIR}/boot.ready" "${PROFILE_AUTH_DIR}/vnc.ready" "${PROFILE_AUTH_DIR}/workspace.vncsecret" 2>/dev/null || true
  rmdir "${RUNTIME_PID_DIR}" 2>/dev/null || true
}

trap 'if (( BOOTSTRAP_COMPLETE == 0 )); then cleanup_failed_bootstrap; fi' EXIT

ip netns add "${NETNS_NAME}"
ip link add "${VETH_HOST}" type veth peer name eth0 netns "${NETNS_NAME}"

ip addr add "${GATEWAY_CIDR}" dev "${VETH_HOST}"
ip link set "${VETH_HOST}" up

ip netns exec "${NETNS_NAME}" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
ip netns exec "${NETNS_NAME}" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
ip netns exec "${NETNS_NAME}" ip link set dev lo up
ip netns exec "${NETNS_NAME}" ip link set dev eth0 address "${MAC_ADDRESS}"
ip netns exec "${NETNS_NAME}" ip addr add "${GUEST_CIDR}" dev eth0
ip netns exec "${NETNS_NAME}" ip link set dev eth0 up
ip netns exec "${NETNS_NAME}" ip route replace default via "${PROXY_GATEWAY_IP}" dev eth0

# Load fail-closed firewall BEFORE launching any userland daemon or application
ip netns exec "${NETNS_NAME}" nft -f "${NFT_CONF_PATH}"

# Ensure guest UDP/TCP :53 DNS traffic is DNAT-redirected to dedicated Mihomo DNS port
if ! ip netns exec "${NETNS_NAME}" nft list chain inet claudedeck_failclosed nat_output >/dev/null 2>&1; then
  ip netns exec "${NETNS_NAME}" nft -f - <<NFT_DNAT_EOF
table ip claudedeck_dns_nat {
  chain output {
    type nat hook output priority -100;
    udp dport 53 dnat to ${PROXY_GATEWAY_IP}:${DNS_PORT}
    tcp dport 53 dnat to ${PROXY_GATEWAY_IP}:${DNS_PORT}
  }
}
NFT_DNAT_EOF
fi

# Start fail-closed VM-root socat bridges for dedicated profile proxy and native :53 DNS (socat-vnc starts once Xvnc is ready)
if command -v socat >/dev/null 2>&1 && [[ -n "${HOST_PROXY_UPSTREAM}" ]]; then
  nohup socat \
    "TCP-LISTEN:${PROXY_PORT},bind=${PROXY_GATEWAY_IP},reuseaddr,fork" \
    "TCP:${HOST_PROXY_UPSTREAM}:${PROXY_PORT}" \
    > "${RUN_LOG_DIR}/socat-proxy.log" 2>&1 &
  SOCAT_PROXY_PID=$!
  echo "${SOCAT_PROXY_PID}" > "${RUNTIME_PID_DIR}/socat-proxy.pid"

  nohup socat -T 15 \
    "UDP4-LISTEN:${DNS_PORT},bind=${PROXY_GATEWAY_IP},reuseaddr,fork" \
    "UDP4:${HOST_PROXY_UPSTREAM}:${DNS_PORT}" \
    > "${RUN_LOG_DIR}/socat-dns-udp.log" 2>&1 &
  SOCAT_DNS_UDP_PID=$!
  echo "${SOCAT_DNS_UDP_PID}" > "${RUNTIME_PID_DIR}/socat-dns-udp.pid"

  nohup socat \
    "TCP-LISTEN:${DNS_PORT},bind=${PROXY_GATEWAY_IP},reuseaddr,fork" \
    "TCP:${HOST_PROXY_UPSTREAM}:${DNS_PORT}" \
    > "${RUN_LOG_DIR}/socat-dns-tcp.log" 2>&1 &
  SOCAT_DNS_TCP_PID=$!
  echo "${SOCAT_DNS_TCP_PID}" > "${RUNTIME_PID_DIR}/socat-dns-tcp.pid"
fi

# Write fail-closed rootfs entry wrapper for Claude Code CLI in PROFILE_BIN_DIR (never inside WORKSPACE_HOME).
# When invoked from the Lima VM root namespace via `sudo -n`, strictly requires a live namespace PID and enters
# --ipc --mount --uts --net --pid fail-closed (NEVER falling open to runuser in the root namespace).
GUEST_HELPERS_DIR="/usr/local/libexec/desktop-helpers"
CODE_WRAPPER_PATH="${PROFILE_BIN_DIR}/claudedeck-code-shell"
cat > "${CODE_WRAPPER_PATH}" <<WRAPPER_EOF
#!/usr/bin/env bash
set -euo pipefail
if ! [[ "\$(id -u)" -eq 0 ]]; then
  echo "Error: claudedeck-code-shell requires root privileges in host namespace." >&2
  exit 1
fi
NS_PID_FILE="/run/claudedeck/${PROFILE_ID}/namespace.pid"
if [[ ! -f "\${NS_PID_FILE}" && -f "${PROFILE_STATE_DIR}/namespace.pid" ]]; then
  NS_PID_FILE="${PROFILE_STATE_DIR}/namespace.pid"
fi
if [[ ! -f "\${NS_PID_FILE}" ]]; then
  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
  exit 1
fi
PARENT_PID="\$(cat "\${NS_PID_FILE}" 2>/dev/null || true)"
CHILD_PID=""
if [[ "\${PARENT_PID}" =~ ^[0-9]+$ ]]; then
  CHILD_PID="\$(ps -o pid= --ppid "\${PARENT_PID}" 2>/dev/null | awk 'NR==1{print \$1}' || true)"
fi
TARGET_PID="\${CHILD_PID}"
if [[ ! "\${TARGET_PID}" =~ ^[0-9]+$ ]] || ! kill -0 "\${TARGET_PID}" 2>/dev/null; then
  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
  exit 1
fi
EXPECTED_NETNS="\$(stat -Lc '%d:%i' "/run/netns/${NETNS_NAME}" 2>/dev/null || true)"
TARGET_NETNS="\$(stat -Lc '%d:%i' "/proc/\${CHILD_PID}/ns/net" 2>/dev/null || true)"
if [[ -z "\${EXPECTED_NETNS}" || "\${EXPECTED_NETNS}" != "\${TARGET_NETNS}" ]]; then
  echo "Error: Isolated profile namespace netns verification failed; refusing fail-open execution in root namespace." >&2
  exit 1
fi
shopt -s execfail 2>/dev/null || true
exec nsenter --target "\${CHILD_PID}" --ipc --mount --uts --net --pid -- \
  env -i CLAUDEVM_IN_NS=1 PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  "${GUEST_HELPERS_DIR}/code-shell" "\$@"
echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
exit 1
WRAPPER_EOF
chown root:root "${CODE_WRAPPER_PATH}"
chmod 0700 "${CODE_WRAPPER_PATH}"

OAUTH_DELIVER_WRAPPER_PATH="${PROFILE_BIN_DIR}/claudedeck-oauth-deliver"
cat > "${OAUTH_DELIVER_WRAPPER_PATH}" <<OAUTH_WRAPPER_EOF
#!/usr/bin/env bash
set -euo pipefail
if ! [[ "\$(id -u)" -eq 0 ]]; then
  echo "Error: claudedeck-oauth-deliver requires root privileges in host namespace." >&2
  exit 1
fi
NS_PID_FILE="/run/claudedeck/${PROFILE_ID}/namespace.pid"
if [[ ! -f "\${NS_PID_FILE}" && -f "${PROFILE_STATE_DIR}/namespace.pid" ]]; then
  NS_PID_FILE="${PROFILE_STATE_DIR}/namespace.pid"
fi
if [[ ! -f "\${NS_PID_FILE}" ]]; then
  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
  exit 1
fi
PARENT_PID="\$(cat "\${NS_PID_FILE}" 2>/dev/null || true)"
CHILD_PID=""
if [[ "\${PARENT_PID}" =~ ^[0-9]+$ ]]; then
  CHILD_PID="\$(ps -o pid= --ppid "\${PARENT_PID}" 2>/dev/null | awk 'NR==1{print \$1}' || true)"
fi
TARGET_PID="\${CHILD_PID}"
if [[ ! "\${TARGET_PID}" =~ ^[0-9]+$ ]] || ! kill -0 "\${TARGET_PID}" 2>/dev/null; then
  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
  exit 1
fi
EXPECTED_NETNS="\$(stat -Lc '%d:%i' "/run/netns/${NETNS_NAME}" 2>/dev/null || true)"
TARGET_NETNS="\$(stat -Lc '%d:%i' "/proc/\${CHILD_PID}/ns/net" 2>/dev/null || true)"
if [[ -z "\${EXPECTED_NETNS}" || "\${EXPECTED_NETNS}" != "\${TARGET_NETNS}" ]]; then
  echo "Error: Isolated profile namespace netns verification failed; refusing fail-open execution in root namespace." >&2
  exit 1
fi
shopt -s execfail 2>/dev/null || true
exec nsenter --target "\${CHILD_PID}" --ipc --mount --uts --net --pid -- \
  env -i CLAUDEVM_IN_NS=1 PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  "${GUEST_HELPERS_DIR}/oauth-deliver" "\$@"
echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
exit 1
OAUTH_WRAPPER_EOF
chown root:root "${OAUTH_DELIVER_WRAPPER_PATH}"
chmod 0700 "${OAUTH_DELIVER_WRAPPER_PATH}"

PTY_WRAPPER_PATH="${PROFILE_BIN_DIR}/claudedeck-pty-shell"
cat > "${PTY_WRAPPER_PATH}" <<PTY_WRAPPER_EOF
#!/usr/bin/env bash
set -euo pipefail
if ! [[ "\$(id -u)" -eq 0 ]]; then
  echo "Error: claudedeck-pty-shell requires root privileges in host namespace." >&2
  exit 1
fi
NS_PID_FILE="/run/claudedeck/${PROFILE_ID}/namespace.pid"
if [[ ! -f "\${NS_PID_FILE}" && -f "${PROFILE_STATE_DIR}/namespace.pid" ]]; then
  NS_PID_FILE="${PROFILE_STATE_DIR}/namespace.pid"
fi
if [[ ! -f "\${NS_PID_FILE}" ]]; then
  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
  exit 1
fi
PARENT_PID="\$(cat "\${NS_PID_FILE}" 2>/dev/null || true)"
CHILD_PID=""
if [[ "\${PARENT_PID}" =~ ^[0-9]+$ ]]; then
  CHILD_PID="\$(ps -o pid= --ppid "\${PARENT_PID}" 2>/dev/null | awk 'NR==1{print \$1}' || true)"
fi
TARGET_PID="\${CHILD_PID}"
if [[ ! "\${TARGET_PID}" =~ ^[0-9]+$ ]] || ! kill -0 "\${TARGET_PID}" 2>/dev/null; then
  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
  exit 1
fi
EXPECTED_NETNS="\$(stat -Lc '%d:%i' "/run/netns/${NETNS_NAME}" 2>/dev/null || true)"
TARGET_NETNS="\$(stat -Lc '%d:%i' "/proc/\${CHILD_PID}/ns/net" 2>/dev/null || true)"
if [[ -z "\${EXPECTED_NETNS}" || "\${EXPECTED_NETNS}" != "\${TARGET_NETNS}" ]]; then
  echo "Error: Isolated profile namespace netns verification failed; refusing fail-open execution in root namespace." >&2
  exit 1
fi
shopt -s execfail 2>/dev/null || true
exec nsenter --target "\${CHILD_PID}" --ipc --mount --uts --net --pid -- \
  env -i CLAUDEVM_IN_NS=1 PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  "${GUEST_HELPERS_DIR}/pty-shell" "\$@"
echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2
exit 1
PTY_WRAPPER_EOF
chown root:root "${PTY_WRAPPER_PATH}"
chmod 0700 "${PTY_WRAPPER_PATH}"

# 4. Write inner namespace init payload executed under unshare --ipc --uts --mount --pid --fork --mount-proc --kill-child=SIGKILL
INNER_SCRIPT="${PROFILE_STATE_DIR}/ns-inner-boot.sh"
cat > "${INNER_SCRIPT}" <<'INNER_EOF'
#!/usr/bin/env bash
set -euo pipefail

mount --make-rprivate /
if ! mountpoint -q /proc 2>/dev/null; then
  mount -t proc proc /proc
fi

# Give each profile namespace a clean, isolated /tmp, /dev/shm, and /var/tmp
# (prevents stale X11 locks, POSIX shm leaks, and cross-profile temp file correlation)
mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp
mkdir -p -m 1777 /tmp/.X11-unix /tmp/.ICE-unix
mkdir -p /dev/shm && mount -t tmpfs -o mode=1777,nosuid,nodev,size=256m tmpfs /dev/shm
mkdir -p /var/tmp && mount -t tmpfs -o mode=1777,nosuid,nodev,size=256m tmpfs /var/tmp

# Mount neutral per-session auth & staging tmpfs at /run/desktop-session BEFORE /etc and /workspace/projects
# so overlayfs upperdir, bindfs /proc/*/cmdline, Xauthority, and vncpasswd files stay private and neutral
SESSION_RUN_DIR="/run/desktop-session"
mkdir -p "${SESSION_RUN_DIR}"
mount -t tmpfs -o mode=0711,size=32m,uid=0,gid=0 tmpfs "${SESSION_RUN_DIR}"

# Never follow symlinks when bind-mounting /etc files (prevents clobbering /usr/share/zoneinfo/Etc/UTC)
safe_bind_etc() {
  local src_file="$1"
  local dst_file="$2"
  if [[ -e "${dst_file}" && ! -L "${dst_file}" ]]; then
    mount --bind "${src_file}" "${dst_file}"
  else
    echo "Warning: skipping bind-mount on symlink or missing '${dst_file}'; relying on explicit env isolation." >&2
  fi
}

# Prefer a private tmpfs-backed overlayfs over /etc so Debian symlinks (/etc/localtime -> host TZ,
# /etc/resolv.conf -> systemd stub) are cleanly isolated per profile without modifying the base VM /etc.
# Keep the backing parent 0700 while giving upperdir 0755 so merged /etc stays world-readable (0755) for non-root users.
mkdir -p -m 0700 "${SESSION_RUN_DIR}/etc-ovl"
mkdir -p -m 0755 "${SESSION_RUN_DIR}/etc-ovl/upper"
mkdir -p -m 0700 "${SESSION_RUN_DIR}/etc-ovl/work"
ETC_OVERLAY_MOUNTED=0
if mount -t overlay overlay -o "lowerdir=/etc,upperdir=${SESSION_RUN_DIR}/etc-ovl/upper,workdir=${SESSION_RUN_DIR}/etc-ovl/work" /etc 2>/dev/null; then
  ETC_OVERLAY_MOUNTED=1
  chmod 0755 /etc
  for etc_name in passwd group subuid subgid machine-id hostname timezone hosts resolv.conf; do
    if [[ -f "${ETC_OVERLAY_DIR}/${etc_name}" ]]; then
      rm -f "/etc/${etc_name}"
      cp -f "${ETC_OVERLAY_DIR}/${etc_name}" "/etc/${etc_name}"
      chmod 0644 "/etc/${etc_name}"
    fi
  done
  if [[ -f "/usr/share/zoneinfo/${TZ_IANA}" ]]; then
    rm -f /etc/localtime
    ln -s "/usr/share/zoneinfo/${TZ_IANA}" /etc/localtime
  elif [[ -f "${ETC_OVERLAY_DIR}/localtime" ]]; then
    rm -f /etc/localtime
    cp -f "${ETC_OVERLAY_DIR}/localtime" /etc/localtime
    chmod 0644 /etc/localtime
  fi
else
  safe_bind_etc "${ETC_OVERLAY_DIR}/passwd" /etc/passwd
  safe_bind_etc "${ETC_OVERLAY_DIR}/group" /etc/group
  safe_bind_etc "${ETC_OVERLAY_DIR}/subuid" /etc/subuid
  safe_bind_etc "${ETC_OVERLAY_DIR}/subgid" /etc/subgid
  safe_bind_etc "${ETC_OVERLAY_DIR}/machine-id" /etc/machine-id
  safe_bind_etc "${ETC_OVERLAY_DIR}/hostname" /etc/hostname
  safe_bind_etc "${ETC_OVERLAY_DIR}/timezone" /etc/timezone
  safe_bind_etc "${ETC_OVERLAY_DIR}/hosts" /etc/hosts
  if [[ -L /etc/resolv.conf ]]; then
    resolv_target="$(readlink -m /etc/resolv.conf 2>/dev/null || true)"
    if [[ "${resolv_target}" == /run/systemd/resolve/* ]]; then
      mkdir -p /run/systemd/resolve
      mount -t tmpfs -o mode=0755,size=1m,uid=0,gid=0 tmpfs /run/systemd/resolve
      mkdir -p -m 0755 "$(dirname "${resolv_target}")"
      cp -f "${ETC_OVERLAY_DIR}/resolv.conf" "${resolv_target}"
      chmod 0644 "${resolv_target}"
    elif [[ "${resolv_target}" == /run/*/* && "${resolv_target}" != "${SESSION_RUN_DIR}"/* ]]; then
      resolv_target_dir="$(dirname "${resolv_target}")"
      mkdir -p "${resolv_target_dir}"
      mount -t tmpfs -o mode=0755,size=1m,uid=0,gid=0 tmpfs "${resolv_target_dir}"
      cp -f "${ETC_OVERLAY_DIR}/resolv.conf" "${resolv_target}"
      chmod 0644 "${resolv_target}"
    else
      safe_bind_etc "${ETC_OVERLAY_DIR}/resolv.conf" /etc/resolv.conf
    fi
  else
    safe_bind_etc "${ETC_OVERLAY_DIR}/resolv.conf" /etc/resolv.conf
  fi
  safe_bind_etc "${ETC_OVERLAY_DIR}/localtime" /etc/localtime
fi

# Install per-profile Chromium managed policy into /etc/chromium/policies/managed/claudedeck.json
CHROMIUM_MANAGED_POLICY_SRC="${PROFILE_STATE_DIR}/etc-overlay/chromium-managed-policy.json"
if [[ -f "${CHROMIUM_MANAGED_POLICY_SRC}" && ! -L "${CHROMIUM_MANAGED_POLICY_SRC}" ]]; then
  if (( ETC_OVERLAY_MOUNTED == 1 )); then
    install -d -m 0755 -o root -g root /etc/chromium /etc/chromium/policies /etc/chromium/policies/managed
    install -m 0644 -o root -g root "${CHROMIUM_MANAGED_POLICY_SRC}" /etc/chromium/policies/managed/claudedeck.json
  else
    mkdir -p /etc/chromium/policies/managed
    mount -t tmpfs -o mode=0755,size=1m,uid=0,gid=0 tmpfs /etc/chromium/policies/managed
    install -m 0644 -o root -g root "${CHROMIUM_MANAGED_POLICY_SRC}" /etc/chromium/policies/managed/claudedeck.json
  fi
fi

# Enforce cross-UID loopback 127.0.0.1:9229 nftables skuid guard BEFORE launching any user process:
# ONLY root (0) and WORKSPACE_USER may connect to loopback TCP port 9229 (BROWSER_USER gets immediate TCP RST).
WORKSPACE_UID="$(id -u "${WORKSPACE_USER}")"
if [[ ! "${WORKSPACE_UID}" =~ ^[0-9]+$ || "${WORKSPACE_UID}" -eq 0 ]]; then
  echo "Error: invalid WORKSPACE_UID '${WORKSPACE_UID}' for '${WORKSPACE_USER}'" >&2
  exit 1
fi
if command -v nft >/dev/null 2>&1; then
  if nft list chain inet claudedeck_failclosed output >/dev/null 2>&1; then
    nft -f - <<NFT_CDP_SKUID_EOF
insert rule inet claudedeck_failclosed output oifname "lo" tcp dport 9229 meta skuid != { 0, ${WORKSPACE_UID} } reject with tcp reset
NFT_CDP_SKUID_EOF
  elif nft list chain inet claudedeck output >/dev/null 2>&1; then
    nft -f - <<NFT_CDP_SKUID_EOF
insert rule inet claudedeck output oifname "lo" tcp dport 9229 meta skuid != { 0, ${WORKSPACE_UID} } reject with tcp reset
NFT_CDP_SKUID_EOF
  else
    nft -f - <<NFT_CDP_SKUID_EOF
table inet claudedeck_cdp_guard {
  chain output {
    type filter hook output priority -10; policy accept;
    oifname "lo" tcp dport 9229 meta skuid != { 0, ${WORKSPACE_UID} } reject with tcp reset
  }
}
NFT_CDP_SKUID_EOF
  fi
fi

if [[ -d /var/lib/dbus ]] && [[ ! -L /var/lib/dbus/machine-id || "$(readlink /var/lib/dbus/machine-id 2>/dev/null || true)" != "/etc/machine-id" ]]; then
  mount -t tmpfs -o mode=0755,size=1m,uid=0,gid=0 tmpfs /var/lib/dbus && ln -s /etc/machine-id /var/lib/dbus/machine-id
fi

hostname "${GUEST_HOSTNAME}"

# Mount clean tmpfs over /home so cross-profile /home/* directories and Lima's host-named home are completely invisible,
# then bind this profile's persistent workspace home (${PROFILE_STATE_DIR}/homes/ws)
mount -t tmpfs -o mode=0755,size=64m tmpfs /home
install -d -m 0700 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "/home/${WORKSPACE_USER}"
mount --bind "${PROFILE_STATE_DIR}/homes/ws" "/home/${WORKSPACE_USER}"
if [[ "${WORKSPACE_HOME}" != "/home/${WORKSPACE_USER}" ]]; then
  install -d -m 0700 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "${WORKSPACE_HOME}"
  mount --bind "${PROFILE_STATE_DIR}/homes/ws" "${WORKSPACE_HOME}"
fi
if [[ "${BROWSER_USER}" != "${WORKSPACE_USER}" && -d "${PROFILE_STATE_DIR}/homes/br" ]]; then
  install -d -m 0700 -o "${BROWSER_USER}" -g "${BROWSER_USER}" "/home/${BROWSER_USER}"
  mount --bind "${PROFILE_STATE_DIR}/homes/br" "/home/${BROWSER_USER}"
  if [[ "${BROWSER_HOME}" != "/home/${BROWSER_USER}" ]]; then
    install -d -m 0700 -o "${BROWSER_USER}" -g "${BROWSER_USER}" "${BROWSER_HOME}"
    mount --bind "${PROFILE_STATE_DIR}/homes/br" "${BROWSER_HOME}"
  fi
fi
if [[ ! -L "${WORKSPACE_HOME}/workspace" ]]; then
  install -d -m 0755 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "${WORKSPACE_HOME}/workspace"
fi

# Unconditionally mount private tmpfs on /workspace/projects and bind ONLY authorized mounts from mounts.manifest
# Uses bindfs when available so guest workspaceUser owns the mounted project cleanly with zero host UID/username leak
PROFILE_MOUNTS_ROOT="/var/lib/claudedeck/mounts/${PROFILE_ID}"
MOUNTS_MANIFEST_PATH="${PROFILE_STATE_DIR}/mounts.manifest"
WS_GID="$(id -g "${WORKSPACE_USER}")"
mkdir -p /workspace/projects
mount -t tmpfs -o "mode=0750,uid=0,gid=${WS_GID}" tmpfs /workspace/projects

mount_project_alias() {
  local alias_name="$1"
  local mount_mode="$2"
  local mount_src="${SESSION_RUN_DIR}/mnt-src/${alias_name}"
  if [[ ! "${alias_name}" =~ ^[A-Za-z0-9._-]+$ || "${alias_name}" == "." || "${alias_name}" == ".." ]]; then
    echo "Warning: skipping invalid mount alias '${alias_name}'" >&2
    return 0
  fi
  if [[ ! -d "${mount_src}" || -L "${mount_src}" ]]; then
    return 0
  fi
  mkdir -p "/workspace/projects/${alias_name}"
  local bindfs_opts="allow_other,default_permissions,fsname=projectfs"
  local bindfs_extra=()
  if [[ "${mount_mode}" == "ro" ]]; then
    bindfs_opts="ro,allow_other,default_permissions,fsname=projectfs"
    bindfs_extra=(--perms=a-w)
  fi
  if command -v bindfs >/dev/null 2>&1 && [[ -c /dev/fuse ]]; then
    if ! bindfs --force-user="${WORKSPACE_USER}" --force-group="${WORKSPACE_USER}" \
      ${bindfs_extra[@]+"${bindfs_extra[@]}"} \
      -o "${bindfs_opts}" \
      "${mount_src}" "/workspace/projects/${alias_name}" 2>/dev/null; then
      mount --bind "${mount_src}" "/workspace/projects/${alias_name}"
      if [[ "${mount_mode}" == "ro" ]]; then
        mount -o remount,bind,ro "/workspace/projects/${alias_name}"
      fi
    fi
  else
    mount --bind "${mount_src}" "/workspace/projects/${alias_name}"
    if [[ "${mount_mode}" == "ro" ]]; then
      mount -o remount,bind,ro "/workspace/projects/${alias_name}"
    fi
  fi
}

if [[ -d "${PROFILE_MOUNTS_ROOT}" ]]; then
  mkdir -p "${SESSION_RUN_DIR}/mnt-src" && mount --rbind "${PROFILE_MOUNTS_ROOT}" "${SESSION_RUN_DIR}/mnt-src" && mount --make-rprivate "${SESSION_RUN_DIR}/mnt-src"
  if [[ -f "${MOUNTS_MANIFEST_PATH}" ]]; then
    while IFS=$'\t' read -r manifest_alias manifest_mode || [[ -n "${manifest_alias}" ]]; do
      manifest_mode="${manifest_mode%$'\r'}"
      if [[ -z "${manifest_alias}" || "${manifest_alias}" =~ ^[[:space:]]*# ]]; then
        continue
      fi
      if [[ "${manifest_mode}" != "rw" ]]; then
        manifest_mode="ro"
      fi
      mount_project_alias "${manifest_alias}" "${manifest_mode}"
    done < "${MOUNTS_MANIFEST_PATH}"
  else
    for mount_src in "${SESSION_RUN_DIR}/mnt-src"/*; do
      if [[ -d "${mount_src}" && ! -L "${mount_src}" ]]; then
        mount_project_alias "$(basename "${mount_src}")" "ro"
      fi
    done
  fi
  umount -R -l "${SESSION_RUN_DIR}/mnt-src" && rmdir "${SESSION_RUN_DIR}/mnt-src" || true
fi

PROXY_HTTP_URL="http://${PROXY_GATEWAY_IP}:${PROXY_PORT}"
PROXY_SOCKS_URL="socks5h://${PROXY_GATEWAY_IP}:${PROXY_PORT}"

# Bind-mount ${RUN_LOG_DIR} onto root-only /var/log/desktop-session BEFORE masking /var/lib/claudedeck
SESSION_LOG_DIR="/var/log/desktop-session"
install -d -m 0700 -o root -g root "${SESSION_LOG_DIR}"
mount --bind "${RUN_LOG_DIR}" "${SESSION_LOG_DIR}"
chmod 0700 "${SESSION_LOG_DIR}"
if [[ -n "${CHROMIUM_FLAGS_PATH}" && -f "${CHROMIUM_FLAGS_PATH}" ]]; then
  cp -f "${CHROMIUM_FLAGS_PATH}" "${SESSION_LOG_DIR}/chromium-flags.json"
  chmod 0600 "${SESSION_LOG_DIR}/chromium-flags.json"
fi

# Stage synthetic SMBIOS / DMI single-line files into ${SESSION_RUN_DIR}/dmi-id and bind-mount read-only onto /sys/class/dmi/id
DMI_BUNDLE_DIR="${PROFILE_STATE_DIR}/dmi-id"
DMI_SESSION_DIR="${SESSION_RUN_DIR}/dmi-id"
if [[ -d "${DMI_BUNDLE_DIR}" && ! -L "${DMI_BUNDLE_DIR}" ]]; then
  install -d -m 0755 -o root -g root "${DMI_SESSION_DIR}"
  shopt -s nullglob
  for dmi_entry in "${DMI_BUNDLE_DIR}"/*; do
    [[ -f "${dmi_entry}" && ! -L "${dmi_entry}" ]] || continue
    dmi_leaf="$(basename "${dmi_entry}")"
    [[ "${dmi_leaf}" =~ ^[a-z0-9_]+$ ]] || continue
    case "${dmi_leaf}" in
      *_serial|product_uuid)
        install -m 0400 -o root -g root "${dmi_entry}" "${DMI_SESSION_DIR}/${dmi_leaf}"
        ;;
      *)
        install -m 0444 -o root -g root "${dmi_entry}" "${DMI_SESSION_DIR}/${dmi_leaf}"
        ;;
    esac
    if [[ -d /sys/class/dmi/id && -e "/sys/class/dmi/id/${dmi_leaf}" && ! -L "/sys/class/dmi/id/${dmi_leaf}" ]]; then
      mount --bind "${DMI_SESSION_DIR}/${dmi_leaf}" "/sys/class/dmi/id/${dmi_leaf}" 2>/dev/null || true
      mount -o remount,ro,bind "/sys/class/dmi/id/${dmi_leaf}" 2>/dev/null || true
    fi
  done
  shopt -u nullglob
fi

# Stage unpacked Guest Chromium MV3 extension into world-readable 0555 ${SESSION_RUN_DIR}/chromium-ext
EXT_BUNDLE_DIR="${PROFILE_STATE_DIR}/chromium-ext"
SESSION_CHROMIUM_EXT_DIR="${SESSION_RUN_DIR}/chromium-ext"
CHROMIUM_EXT_ARGS=()
if [[ -d "${EXT_BUNDLE_DIR}" && ! -L "${EXT_BUNDLE_DIR}" && -f "${EXT_BUNDLE_DIR}/manifest.json" && ! -L "${EXT_BUNDLE_DIR}/manifest.json" ]]; then
  install -d -m 0755 -o root -g root "${SESSION_CHROMIUM_EXT_DIR}"
  shopt -s nullglob
  for ext_entry in "${EXT_BUNDLE_DIR}"/*; do
    [[ -f "${ext_entry}" && ! -L "${ext_entry}" ]] || continue
    ext_leaf="$(basename "${ext_entry}")"
    [[ "${ext_leaf}" =~ ^[A-Za-z0-9._-]+$ ]] || continue
    install -m 0444 -o root -g root "${ext_entry}" "${SESSION_CHROMIUM_EXT_DIR}/${ext_leaf}"
  done
  shopt -u nullglob
  chmod 0555 "${SESSION_CHROMIUM_EXT_DIR}"
  CHROMIUM_EXT_ARGS=("--load-extension=${SESSION_CHROMIUM_EXT_DIR}")
fi

CHROMIUM_GPU_ARGS=()
OAUTH_GPU_ARGS_LINE=""
if [[ "${WEBGL_POLICY}" == "disabled" ]]; then
  CHROMIUM_GPU_ARGS=("--disable-gpu")
  OAUTH_GPU_ARGS_LINE='  --disable-gpu \'
else
  CHROMIUM_GPU_ARGS=("--enable-webgl" "--ignore-gpu-blocklist" "--use-gl=angle" "--use-angle=swiftshader")
  OAUTH_GPU_ARGS_LINE='  --enable-webgl --ignore-gpu-blocklist --use-gl=angle --use-angle=swiftshader \'
fi

# Mount neutral root-owned tmpfs at /usr/local/libexec/desktop-helpers so guest PATH and BROWSER
# expose zero `claudedeck` or `PROFILE_ID` strings
GUEST_HELPERS_DIR="/usr/local/libexec/desktop-helpers"
mkdir -p "${GUEST_HELPERS_DIR}"
mount -t tmpfs -o mode=0755,size=8m,uid=0,gid=0 tmpfs "${GUEST_HELPERS_DIR}"
if [[ -n "${CHROMIUM_FLAGS_PATH}" && -f "${CHROMIUM_FLAGS_PATH}" ]]; then
  cp -f "${CHROMIUM_FLAGS_PATH}" "${GUEST_HELPERS_DIR}/chromium-flags.json"
  chown root:root "${GUEST_HELPERS_DIR}/chromium-flags.json"
  chmod 0644 "${GUEST_HELPERS_DIR}/chromium-flags.json"
fi

CLEAN_GUEST_PATH="${GUEST_HELPERS_DIR}:${WORKSPACE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
CLEAN_SYSTEM_FALLBACK_PATH="${WORKSPACE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
WS_AUTH_DIR="${SESSION_RUN_DIR}/ws"
WS_XAUTH="${WS_AUTH_DIR}/Xauthority"
OPEN_URL_PATH="${GUEST_HELPERS_DIR}/open-url"
OAUTH_BROWSER_PATH="${GUEST_HELPERS_DIR}/claude-oauth-browser"
XDG_OPEN_WRAPPER_PATH="${GUEST_HELPERS_DIR}/xdg-open"
SYSTEM_XDG_OPEN_BACKUP="${GUEST_HELPERS_DIR}/system-xdg-open"
INNER_OAUTH_DELIVER="${GUEST_HELPERS_DIR}/oauth-deliver"
INNER_PTY_SHELL="${GUEST_HELPERS_DIR}/pty-shell"
MANUAL_CHROMIUM_DIAG_PATH="${GUEST_HELPERS_DIR}/manual-chromium-diag"

# Install neutral in-namespace code-shell helper (invoked by rootfs claudedeck-code-shell via nsenter or by guest user)
# Keeps interactive claude PTY streams 100% untouched and dynamically selects the starting working directory:
#   - 1 mounted project subdir  -> /workspace/projects/<alias>
#   - >=2 mounted project subdirs -> /workspace/projects
#   - 0 mounted project subdirs -> ${WORKSPACE_HOME}/workspace (writable)
INNER_CODE_SHELL="${GUEST_HELPERS_DIR}/code-shell"
cat > "${INNER_CODE_SHELL}" <<INNER_WRAPPER_EOF
#!/usr/bin/env bash
set -euo pipefail
resolve_code_start_dir() {
  local proj_dirs=()
  local entry
  if [[ -d /workspace/projects ]]; then
    shopt -s nullglob
    for entry in /workspace/projects/*; do
      if [[ -d "\${entry}" && ! -L "\${entry}" ]]; then
        proj_dirs+=("\${entry}")
      fi
    done
    shopt -u nullglob
  fi
  if (( \${#proj_dirs[@]} == 1 )); then
    printf '%s' "\${proj_dirs[0]}"
  elif (( \${#proj_dirs[@]} >= 2 )); then
    printf '%s' "/workspace/projects"
  else
    printf '%s' "${WORKSPACE_HOME}/workspace"
  fi
}
START_DIR="\$(resolve_code_start_dir)"
if [[ "\$(id -u)" -eq 0 ]]; then
  exec runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    SHELL="/bin/bash" \
    TERM="xterm-256color" \
    COLORTERM="truecolor" \
    PATH="${CLEAN_GUEST_PATH}" \
    BROWSER="${OPEN_URL_PATH}" \
    CLAUDE_VM_OPEN_SOURCE="claude-code" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    HTTP_PROXY="${PROXY_HTTP_URL}" \
    HTTPS_PROXY="${PROXY_HTTP_URL}" \
    ALL_PROXY="${PROXY_SOCKS_URL}" \
    http_proxy="${PROXY_HTTP_URL}" \
    https_proxy="${PROXY_HTTP_URL}" \
    all_proxy="${PROXY_SOCKS_URL}" \
    NO_PROXY="127.0.0.1,localhost" \
    no_proxy="127.0.0.1,localhost" \
    bash -c 'if [[ ! -L "\${HOME}/workspace" ]]; then mkdir -p "\${HOME}/workspace" 2>/dev/null || true; fi; cd -- "\$1" && shift && exec claude "\$@"' -- "\${START_DIR}" "\$@"
fi
if [[ ! -L "${WORKSPACE_HOME}/workspace" ]]; then
  mkdir -p "${WORKSPACE_HOME}/workspace" 2>/dev/null || true
fi
cd -- "\${START_DIR}"
exec env -i \
  HOME="${WORKSPACE_HOME}" \
  USER="${WORKSPACE_USER}" \
  LOGNAME="${WORKSPACE_USER}" \
  SHELL="/bin/bash" \
  TERM="xterm-256color" \
  COLORTERM="truecolor" \
  PATH="${CLEAN_GUEST_PATH}" \
  BROWSER="${OPEN_URL_PATH}" \
  CLAUDE_VM_OPEN_SOURCE="claude-code" \
  TZ="${TZ_IANA}" \
  LANG="${POSIX_LOCALE}" \
  LC_ALL="${POSIX_LOCALE}" \
  HTTP_PROXY="${PROXY_HTTP_URL}" \
  HTTPS_PROXY="${PROXY_HTTP_URL}" \
  ALL_PROXY="${PROXY_SOCKS_URL}" \
  http_proxy="${PROXY_HTTP_URL}" \
  https_proxy="${PROXY_HTTP_URL}" \
  all_proxy="${PROXY_SOCKS_URL}" \
  NO_PROXY="127.0.0.1,localhost" \
  no_proxy="127.0.0.1,localhost" \
  claude "\$@"
INNER_WRAPPER_EOF
chown root:root "${INNER_CODE_SHELL}"
chmod 0755 "${INNER_CODE_SHELL}"

# Install interactive guest PTY shell helper (invoked by rootfs claudedeck-pty-shell via nsenter for embedded Claude Code terminal)
cat > "${INNER_PTY_SHELL}" <<INNER_PTY_EOF
#!/usr/bin/env bash
set -euo pipefail
resolve_pty_start_dir() {
  local proj_dirs=()
  local entry
  if [[ -d /workspace/projects ]]; then
    shopt -s nullglob
    for entry in /workspace/projects/*; do
      if [[ -d "\${entry}" && ! -L "\${entry}" ]]; then
        proj_dirs+=("\${entry}")
      fi
    done
    shopt -u nullglob
  fi
  if (( \${#proj_dirs[@]} == 1 )); then
    printf '%s' "\${proj_dirs[0]}"
  elif (( \${#proj_dirs[@]} >= 2 )); then
    printf '%s' "/workspace/projects"
  else
    printf '%s' "${WORKSPACE_HOME}/workspace"
  fi
}
START_DIR="\$(resolve_pty_start_dir)"
CLEAN_PS1='\\[\\e[36m\\]\\u@\\h\\[\\e[0m\\]:\\[\\e[34m\\]\\w\\[\\e[0m\\]\\\$ '
if [[ "\$(id -u)" -eq 0 ]]; then
  if [[ ! -L "${WORKSPACE_HOME}/workspace" ]]; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      mkdir -p "${WORKSPACE_HOME}/workspace" 2>/dev/null || true
  fi
  cd -- "\${START_DIR}"
  exec runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    SHELL="/bin/bash" \
    TERM="xterm-256color" \
    COLORTERM="truecolor" \
    PS1="\${CLEAN_PS1}" \
    PATH="${CLEAN_GUEST_PATH}" \
    BROWSER="${OPEN_URL_PATH}" \
    CLAUDE_VM_OPEN_SOURCE="claude-code" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    HTTP_PROXY="${PROXY_HTTP_URL}" \
    HTTPS_PROXY="${PROXY_HTTP_URL}" \
    ALL_PROXY="${PROXY_SOCKS_URL}" \
    http_proxy="${PROXY_HTTP_URL}" \
    https_proxy="${PROXY_HTTP_URL}" \
    all_proxy="${PROXY_SOCKS_URL}" \
    NO_PROXY="127.0.0.1,localhost" \
    no_proxy="127.0.0.1,localhost" \
    /bin/bash --noprofile --norc -i "\$@"
fi
if [[ ! -L "${WORKSPACE_HOME}/workspace" ]]; then
  mkdir -p "${WORKSPACE_HOME}/workspace" 2>/dev/null || true
fi
cd -- "\${START_DIR}"
exec env -i \
  HOME="${WORKSPACE_HOME}" \
  USER="${WORKSPACE_USER}" \
  LOGNAME="${WORKSPACE_USER}" \
  SHELL="/bin/bash" \
  TERM="xterm-256color" \
  COLORTERM="truecolor" \
  PS1="\${CLEAN_PS1}" \
  PATH="${CLEAN_GUEST_PATH}" \
  BROWSER="${OPEN_URL_PATH}" \
  CLAUDE_VM_OPEN_SOURCE="claude-code" \
  TZ="${TZ_IANA}" \
  LANG="${POSIX_LOCALE}" \
  LC_ALL="${POSIX_LOCALE}" \
  HTTP_PROXY="${PROXY_HTTP_URL}" \
  HTTPS_PROXY="${PROXY_HTTP_URL}" \
  ALL_PROXY="${PROXY_SOCKS_URL}" \
  http_proxy="${PROXY_HTTP_URL}" \
  https_proxy="${PROXY_HTTP_URL}" \
  all_proxy="${PROXY_SOCKS_URL}" \
  NO_PROXY="127.0.0.1,localhost" \
  no_proxy="127.0.0.1,localhost" \
  /bin/bash --noprofile --norc -i "\$@"
INNER_PTY_EOF
chown root:root "${INNER_PTY_SHELL}"
chmod 0755 "${INNER_PTY_SHELL}"

# Install fail-closed in-namespace OAuth callback & claude:// deep-link delivery helper under WORKSPACE_USER
cat > "${INNER_OAUTH_DELIVER}" <<INNER_OAUTH_EOF
#!/usr/bin/env bash
set -euo pipefail
if [[ "\$(id -u)" -eq 0 ]]; then
  exec runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    PATH="${CLEAN_GUEST_PATH}" \
    "${INNER_OAUTH_DELIVER}" "\$@"
fi
if [[ \$# -lt 2 ]]; then
  echo "Usage: oauth-deliver <claude-uri|http-loopback> <target> [expected-host]" >&2
  exit 2
fi
SUBCMD="\$1"
TARGET_URI="\$2"
EXPECTED_HOST_ARG="\${3:-}"
case "\${SUBCMD}" in
  claude-uri)
    if (( \${#TARGET_URI} > 4096 )); then
      echo "Error: invalid or oversized claude:// URI." >&2
      exit 2
    fi
    if ! /usr/bin/python3 -c 'import re, sys; u = sys.argv[1]; ok = len(u) <= 4096 and not any(ord(c) < 0x20 or ord(c) == 0x7f for c in u) and (chr(36) + "(") not in u and bool(re.match(r"^claude://[A-Za-z0-9._~:/?#\[\]@!\$&'\''()*+,;=%-]+\Z", u, re.IGNORECASE)) and not bool(re.match(r"^claude:///?\Z", u, re.IGNORECASE)); sys.exit(0 if ok else 2)' "\${TARGET_URI}"; then
      echo "Error: invalid claude:// URI format." >&2
      exit 2
    fi
    TARGET_URI="claude://\${TARGET_URI:9}"
    export HOME="${WORKSPACE_HOME}"
    export USER="${WORKSPACE_USER}"
    export LOGNAME="${WORKSPACE_USER}"
    export PATH="${CLEAN_GUEST_PATH}"
    export BROWSER="${OPEN_URL_PATH}"
    export CLAUDE_VM_OPEN_SOURCE="claude-desktop"
    export DISPLAY="${VNC_DISPLAY}"
    export XAUTHORITY="${WS_XAUTH}"
    export XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}"
    export XDG_CURRENT_DESKTOP="XFCE"
    export DESKTOP_SESSION="xfce"
    export XDG_SESSION_TYPE="x11"
    export TZ="${TZ_IANA}"
    export LANG="${POSIX_LOCALE}"
    export LC_ALL="${POSIX_LOCALE}"
    export HTTP_PROXY="${PROXY_HTTP_URL}"
    export HTTPS_PROXY="${PROXY_HTTP_URL}"
    export ALL_PROXY="${PROXY_SOCKS_URL}"
    export http_proxy="${PROXY_HTTP_URL}"
    export https_proxy="${PROXY_HTTP_URL}"
    export all_proxy="${PROXY_SOCKS_URL}"
    export NO_PROXY="127.0.0.1,localhost"
    export no_proxy="127.0.0.1,localhost"
    export GTK_USE_PORTAL="0"
    MY_UID="\$(id -u)"
    BUS_ADDR_FILE="\${XDG_RUNTIME_DIR}/bus-address"
    if [[ -f "\${BUS_ADDR_FILE}" && ! -L "\${BUS_ADDR_FILE}" && "\$(stat -c '%u' "\${BUS_ADDR_FILE}" 2>/dev/null || echo '')" == "\${MY_UID}" ]]; then
      saved_bus_addr="\$(head -n 1 "\${BUS_ADDR_FILE}" 2>/dev/null || true)"
      if [[ "\${saved_bus_addr}" == unix:* ]]; then
        export DBUS_SESSION_BUS_ADDRESS="\${saved_bus_addr}"
      fi
    fi
    if [[ -z "\${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
      for proc_env in /proc/[0-9]*/environ; do
        [[ -r "\${proc_env}" ]] || continue
        proc_dir="\${proc_env%/environ}"
        [[ "\$(stat -c '%u' "\${proc_dir}" 2>/dev/null || echo '')" == "\${MY_UID}" ]] || continue
        proc_cmd="\$( { tr '\0' ' ' < "\${proc_dir}/cmdline"; } 2>/dev/null || true )"
        if [[ "\${proc_cmd}" == *"claude-desktop"* || "\${proc_cmd}" == *"desktop-session-launch"* ]]; then
          dbus_addr="\$( { tr '\0' '\n' < "\${proc_env}"; } 2>/dev/null | awk -F= '\$1=="DBUS_SESSION_BUS_ADDRESS"{sub(/^[^=]*=/,""); print; exit}' || true )"
          if [[ -n "\${dbus_addr}" ]]; then
            export DBUS_SESSION_BUS_ADDRESS="\${dbus_addr}"
            break
          fi
        fi
      done
    fi
    if ! command -v claude-desktop >/dev/null 2>&1; then
      echo "Error: claude-desktop is not installed inside guest namespace." >&2
      exit 1
    fi
    nohup claude-desktop --no-sandbox --disable-gpu --disable-dev-shm-usage --force-device-scale-factor="${SCREEN_SCALE}" "\${TARGET_URI}" >/dev/null 2>&1 </dev/null &
    printf '{"ok":true,"detail":"Delivered claude:// deep link to guest Claude Desktop."}\n'
    exit 0
    ;;
  http-loopback)
    exec /usr/bin/python3 -c '
import json, re, sys, urllib.error, urllib.parse, urllib.request

raw_url = sys.argv[1]
explicit_host = sys.argv[2].strip() if len(sys.argv) > 2 else ""
if not raw_url or len(raw_url) > 8192 or any(ord(c) < 0x20 or ord(c) == 0x7f or c.isspace() for c in raw_url):
    sys.stderr.write("Error: invalid loopback callback URL characters.\n")
    sys.exit(2)

auth_match = re.match(r"^http://(localhost|127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})(?:[/?#]|\Z)", raw_url, re.IGNORECASE)
parsed = urllib.parse.urlsplit(raw_url)
host_lower = (parsed.hostname or "").lower()
port = parsed.port if auth_match else None
if (
    not auth_match
    or parsed.scheme != "http"
    or host_lower not in ("127.0.0.1", "localhost", "::1")
    or parsed.username is not None
    or parsed.password is not None
    or port is None
    or not (1 <= port <= 65535)
    or port == 9229
    or (5900 <= port <= 5999)
    or (6000 <= port <= 6063)
):
    sys.stderr.write("Error: http-loopback strictly requires http://(localhost|127.0.0.1|[::1]):<1..65535> (excluding reserved ports 9229, 5900-5999, 6000-6063).\n")
    sys.exit(2)

if explicit_host:
    host_match = re.match(r"^(localhost|127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})\Z", explicit_host, re.IGNORECASE)
    if not host_match or int(host_match.group(2)) != port:
        sys.stderr.write("Error: invalid expected Host header for loopback callback.\n")
        sys.exit(2)
    host_header = f"{host_match.group(1).lower()}:{port}"
else:
    host_token = "[::1]" if host_lower == "::1" else host_lower
    host_header = f"{host_token}:{port}"

connect_path = parsed.path if parsed.path else "/"
if parsed.query:
    connect_path = f"{connect_path}?{parsed.query}"
connect_url = f"http://127.0.0.1:{port}{connect_path}"

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
    def http_error_301(self, req, fp, code, msg, headers):
        return fp
    http_error_302 = http_error_303 = http_error_307 = http_error_308 = http_error_301

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler)
req = urllib.request.Request(connect_url, method="GET", headers={"User-Agent": "ClaudeDeck-OAuth-Relay/1.0"})
req.add_header("Host", host_header)

status_code = None
content_type = None
body_preview = ""
redirect_loc = None
ok = False

try:
    resp = opener.open(req, timeout=10.0)
    try:
        status_code = int(getattr(resp, "status", None) or resp.getcode() or 200)
        hdrs = resp.headers
        content_type = hdrs.get("Content-Type")
        redirect_loc = hdrs.get("Location")
        raw_body = resp.read(4096)
        body_preview = raw_body.decode("utf-8", errors="replace")[:512]
        ok = 200 <= status_code < 400
    finally:
        resp.close()
except urllib.error.HTTPError as http_err:
    status_code = int(http_err.code)
    content_type = http_err.headers.get("Content-Type") if http_err.headers else None
    redirect_loc = http_err.headers.get("Location") if http_err.headers else None
    try:
        raw_body = http_err.read(4096)
        body_preview = raw_body.decode("utf-8", errors="replace")[:512]
    except Exception:
        body_preview = str(http_err)[:512]
    ok = 200 <= status_code < 400
except Exception as exc:
    ok = False
    body_preview = str(exc)[:512]

print(json.dumps({
    "ok": ok,
    "statusCode": status_code,
    "contentType": content_type,
    "bodyPreview": body_preview,
    "redirectLocation": redirect_loc,
}, ensure_ascii=False, separators=(",", ":")))
' "\${TARGET_URI}" "\${EXPECTED_HOST_ARG}"
    ;;
  *)
    echo "Error: unsupported oauth-deliver subcommand '\${SUBCMD}'" >&2
    exit 2
    ;;
esac
INNER_OAUTH_EOF
chown root:root "${INNER_OAUTH_DELIVER}"
chmod 0755 "${INNER_OAUTH_DELIVER}"

# Install symlink-safe JSONL open-url interceptor (${GUEST_HELPERS_DIR}/open-url) so guest $BROWSER / xdg-open
# never launches guest X11 Chromium and instead reports http(s):// links to the host embedded browser!
cat > "${OPEN_URL_PATH}" <<OPEN_URL_EOF
#!/usr/bin/env bash
set -euo pipefail
if [[ "\$(id -u)" -eq 0 ]]; then
  exec runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    PATH="${CLEAN_GUEST_PATH}" \
    CLAUDE_VM_OPEN_SOURCE="\${CLAUDE_VM_OPEN_SOURCE:-xdg-open}" \
    "${OPEN_URL_PATH}" "\$@"
fi
TARGET_HTTP_URL=""
TARGET_CLAUDE_URL=""
for arg in "\$@"; do
  arg_lower="\$(printf '%s' "\${arg}" | tr '[:upper:]' '[:lower:]')"
  case "\${arg_lower}" in
    http://*|https://*)
      TARGET_HTTP_URL="\${arg}"
      break
      ;;
    claude://*)
      if [[ -z "\${TARGET_CLAUDE_URL}" ]]; then
        TARGET_CLAUDE_URL="\${arg}"
      fi
      ;;
  esac
done
if [[ -z "\${TARGET_HTTP_URL}" ]]; then
  if [[ -n "\${TARGET_CLAUDE_URL}" ]]; then
    if [[ -x "${INNER_OAUTH_DELIVER}" ]]; then
      exec "${INNER_OAUTH_DELIVER}" claude-uri "\${TARGET_CLAUDE_URL}" >/dev/null
    fi
    exit 1
  fi
  exit 0
fi
exec /usr/bin/python3 -c '
import datetime, json, os, sys, urllib.parse

MAX_OPEN_URL_BYTES = 2 * 1024 * 1024
raw_url = sys.argv[1].strip()
ws_home = sys.argv[2]
raw_src = sys.argv[3].strip() if len(sys.argv) > 3 else ""

FORBIDDEN_URL_META = set([chr(0x60), chr(0x24), chr(0x5c), ";", "|", "<", ">", chr(0x22), chr(0x27)])
if (
    not raw_url
    or len(raw_url) > 8192
    or any(ord(c) <= 0x20 or ord(c) == 0x7f or c in FORBIDDEN_URL_META for c in raw_url)
):
    sys.exit(1)
if raw_url[:7].lower() == "http://":
    raw_url = "http://" + raw_url[7:]
elif raw_url[:8].lower() == "https://":
    raw_url = "https://" + raw_url[8:]
parsed = urllib.parse.urlsplit(raw_url)
if parsed.scheme not in ("http", "https") or not parsed.netloc:
    sys.exit(1)

open_src = raw_src if raw_src in ("claude-desktop", "claude-code", "xdg-open") else "xdg-open"
if not ws_home or os.path.islink(ws_home):
    sys.exit(1)
cache_dir = os.path.join(ws_home, ".cache")
if os.path.islink(cache_dir):
    sys.exit(1)
os.makedirs(cache_dir, mode=0o700, exist_ok=True)
out_file = os.path.join(cache_dir, "claudedeck-open-url.jsonl")
if os.path.islink(out_file):
    sys.exit(1)

try:
    if os.path.exists(out_file) and os.path.getsize(out_file) > MAX_OPEN_URL_BYTES:
        rotated = out_file + ".1"
        if not os.path.islink(rotated):
            os.replace(out_file, rotated)
            os.chmod(rotated, 0o600)
except OSError:
    pass

src_key = "sour" + "ce"
record = {
    "id": os.urandom(8).hex(),
    "url": raw_url,
    src_key: open_src,
    "createdAt": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
}
flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(out_file, flags, 0o600)
try:
    os.fchmod(fd, 0o600)
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    os.write(fd, line.encode("utf-8"))
finally:
    os.close(fd)
' "\${TARGET_HTTP_URL}" "${WORKSPACE_HOME}" "\${CLAUDE_VM_OPEN_SOURCE:-xdg-open}"
OPEN_URL_EOF
chown root:root "${OPEN_URL_PATH}"
chmod 0755 "${OPEN_URL_PATH}"

cat > "${OAUTH_BROWSER_PATH}" <<OAUTH_ALIAS_EOF
#!/usr/bin/env bash
set -euo pipefail
exec "${OPEN_URL_PATH}" "\$@"
OAUTH_ALIAS_EOF
chown root:root "${OAUTH_BROWSER_PATH}"
chmod 0755 "${OAUTH_BROWSER_PATH}"

# Install xdg-open interceptor ahead of /usr/bin on CLEAN_GUEST_PATH AND bind-mounted over /usr/bin/xdg-open:
#   - http:// and https:// -> ${GUEST_HELPERS_DIR}/open-url (JSONL reporting to host embedded browser)
#   - claude:// deep-links -> ${GUEST_HELPERS_DIR}/oauth-deliver claude-uri (fail-closed if unavailable or invalid)
#   - local paths / file:// -> preserved system-xdg-open (with GUEST_HELPERS_DIR stripped from PATH)
cat > "${XDG_OPEN_WRAPPER_PATH}" <<XDG_OPEN_EOF
#!/usr/bin/env bash
set -euo pipefail
FALLBACK_XDG_OPEN="/usr/bin/xdg-open"
if [[ -x "/usr/local/libexec/desktop-helpers/system-xdg-open" ]]; then
  FALLBACK_XDG_OPEN="/usr/local/libexec/desktop-helpers/system-xdg-open"
fi
if [[ \$# -eq 0 ]]; then
  exec env PATH="${CLEAN_SYSTEM_FALLBACK_PATH}" "\${FALLBACK_XDG_OPEN}"
fi
SCAN_URL_ARG=""
for candidate_arg in "\$@"; do
  candidate_lower="\$(printf '%s' "\${candidate_arg}" | tr '[:upper:]' '[:lower:]')"
  case "\${candidate_lower}" in
    http://*|https://*|claude://*)
      SCAN_URL_ARG="\${candidate_arg}"
      break
      ;;
  esac
done
TARGET_ARG="\${SCAN_URL_ARG:-\$1}"
if [[ -z "\${SCAN_URL_ARG}" && "\${TARGET_ARG}" == "--" && \$# -ge 2 ]]; then
  shift
  TARGET_ARG="\$1"
fi
TARGET_LOWER="\$(printf '%s' "\${TARGET_ARG}" | tr '[:upper:]' '[:lower:]')"
case "\${TARGET_LOWER}" in
  http://*|https://*)
    exec "${OPEN_URL_PATH}" "\${TARGET_ARG}"
    ;;
  claude://*)
    if [[ -x "${INNER_OAUTH_DELIVER}" ]]; then
      shopt -s execfail 2>/dev/null || true
      exec "${INNER_OAUTH_DELIVER}" claude-uri "\${TARGET_ARG}" >/dev/null
    fi
    echo "Error: oauth-deliver helper is unavailable; refusing unvalidated claude:// URI." >&2
    exit 1
    ;;
  -*)
    echo "Error: blocked unsupported option flag in xdg-open." >&2
    exit 1
    ;;
  file:///*|/*|./*|../*)
    exec env PATH="${CLEAN_SYSTEM_FALLBACK_PATH}" "\${FALLBACK_XDG_OPEN}" "\$1"
    ;;
  *)
    if [[ "\${TARGET_ARG}" =~ ^[A-Za-z][A-Za-z0-9+.-]*: ]]; then
      echo "Error: blocked unsupported URI scheme in xdg-open." >&2
      exit 1
    fi
    exec env PATH="${CLEAN_SYSTEM_FALLBACK_PATH}" "\${FALLBACK_XDG_OPEN}" "\$1"
    ;;
esac
XDG_OPEN_EOF
chown root:root "${XDG_OPEN_WRAPPER_PATH}"
chmod 0755 "${XDG_OPEN_WRAPPER_PATH}"

# Preserve original /usr/bin/xdg-open at ${GUEST_HELPERS_DIR}/system-xdg-open and bind-mount ${XDG_OPEN_WRAPPER_PATH}
# over /usr/bin/xdg-open (plus private overlayfs over /usr/local/bin/xdg-open) so hardcoded xdg-open paths are intercepted!
if [[ -f /usr/bin/xdg-open && ! -L /usr/bin/xdg-open ]]; then
  install -m 0755 -o root -g root /dev/null "${SYSTEM_XDG_OPEN_BACKUP}"
  mount --bind /usr/bin/xdg-open "${SYSTEM_XDG_OPEN_BACKUP}"
  mount --bind "${XDG_OPEN_WRAPPER_PATH}" /usr/bin/xdg-open
  mount -o remount,ro,bind /usr/bin/xdg-open 2>/dev/null || true
fi
if [[ -d /usr/local/bin && ! -L /usr/local/bin ]]; then
  mkdir -p -m 0700 "${SESSION_RUN_DIR}/usr-local-bin-ovl"
  mkdir -p -m 0755 "${SESSION_RUN_DIR}/usr-local-bin-ovl/upper"
  mkdir -p -m 0700 "${SESSION_RUN_DIR}/usr-local-bin-ovl/work"
  if mount -t overlay overlay -o "lowerdir=/usr/local/bin,upperdir=${SESSION_RUN_DIR}/usr-local-bin-ovl/upper,workdir=${SESSION_RUN_DIR}/usr-local-bin-ovl/work" /usr/local/bin 2>/dev/null; then
    chmod 0755 /usr/local/bin
    install -m 0755 -o root -g root "${XDG_OPEN_WRAPPER_PATH}" /usr/local/bin/xdg-open
  fi
fi

# Register desktop MIME handlers for workspaceUser so GLib gio / Chromium external protocol checks recognize http(s):// and claude://
if [[ ! -L "${WORKSPACE_HOME}/.local" && ! -L "${WORKSPACE_HOME}/.local/share" && ! -L "${WORKSPACE_HOME}/.local/share/applications" && ! -L "${WORKSPACE_HOME}/.config" ]]; then
  runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
    mkdir -p "${WORKSPACE_HOME}/.local/share/applications" "${WORKSPACE_HOME}/.config"
  if [[ ! -L "${WORKSPACE_HOME}/.local/share/applications/open-url.desktop" ]]; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      bash -c 'cat > "$1"' -- "${WORKSPACE_HOME}/.local/share/applications/open-url.desktop" <<DESKTOP_HTTP_EOF
[Desktop Entry]
Type=Application
Name=Web Browser
Exec=${OPEN_URL_PATH} %u
NoDisplay=true
MimeType=x-scheme-handler/http;x-scheme-handler/https;text/html;application/xhtml+xml;
DESKTOP_HTTP_EOF
  fi
  if [[ ! -L "${WORKSPACE_HOME}/.local/share/applications/claude-url-handler.desktop" ]]; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      bash -c 'cat > "$1"' -- "${WORKSPACE_HOME}/.local/share/applications/claude-url-handler.desktop" <<DESKTOP_CLAUDE_EOF
[Desktop Entry]
Type=Application
Name=Claude
Exec=${INNER_OAUTH_DELIVER} claude-uri %u
NoDisplay=true
MimeType=x-scheme-handler/claude;
DESKTOP_CLAUDE_EOF
  fi
  if [[ ! -L "${WORKSPACE_HOME}/.config/mimeapps.list" ]]; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      bash -c 'cat > "$1"' -- "${WORKSPACE_HOME}/.config/mimeapps.list" <<'MIMEAPPS_EOF'
[Default Applications]
x-scheme-handler/http=open-url.desktop
x-scheme-handler/https=open-url.desktop
text/html=open-url.desktop
application/xhtml+xml=open-url.desktop
x-scheme-handler/claude=claude-url-handler.desktop

[Added Associations]
x-scheme-handler/http=open-url.desktop;
x-scheme-handler/https=open-url.desktop;
text/html=open-url.desktop;
application/xhtml+xml=open-url.desktop;
x-scheme-handler/claude=claude-url-handler.desktop;
MIMEAPPS_EOF
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      update-desktop-database "${WORKSPACE_HOME}/.local/share/applications" >/dev/null 2>&1 || true
  fi
fi

# Prepare per-session auth directory inside /run/desktop-session so Xauthority and vncpasswd files
# never reference /var/lib/claudedeck or PROFILE_ID
HOST_SYNC_AUTH_DIR="${SESSION_RUN_DIR}/ctl"
install -d -m 0700 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "${WS_AUTH_DIR}"
PROFILE_AUTH_DIR="${PROFILE_AUTH_DIR:-${PROFILE_STATE_DIR}/auth}"
install -d -m 0700 -o root -g root "${PROFILE_AUTH_DIR}" "${HOST_SYNC_AUTH_DIR}"
mount --bind "${PROFILE_AUTH_DIR}" "${HOST_SYNC_AUTH_DIR}"
chmod 0700 "${HOST_SYNC_AUTH_DIR}"

# Parse optional Chromium anti-leak flags from copied chromium-flags.json BEFORE masking /var/lib/claudedeck
# for on-demand diagnostic helper (never auto-launched; all guest links route to host embedded browser via open-url JSONL).
HELPER_FLAGS_JSON="${GUEST_HELPERS_DIR}/chromium-flags.json"
CHROMIUM_ARGS=()
if [[ -r "${HELPER_FLAGS_JSON}" ]]; then
  if command -v jq >/dev/null 2>&1; then
    while IFS= read -r -d '' flag_arg; do
      if [[ "${flag_arg}" == --host-resolver-rules=* ]]; then
        continue
      fi
      if [[ "${WEBGL_POLICY}" != "disabled" && ( "${flag_arg}" == --use-gl=* || "${flag_arg}" == --use-angle=* || "${flag_arg}" == "--disable-gpu" ) ]]; then
        continue
      fi
      CHROMIUM_ARGS+=("${flag_arg}")
    done < <(jq -j '.args[] | ., "\u0000"' "${HELPER_FLAGS_JSON}")
  elif command -v python3 >/dev/null 2>&1; then
    while IFS= read -r -d '' flag_arg; do
      if [[ "${flag_arg}" == --host-resolver-rules=* ]]; then
        continue
      fi
      if [[ "${WEBGL_POLICY}" != "disabled" && ( "${flag_arg}" == --use-gl=* || "${flag_arg}" == --use-angle=* || "${flag_arg}" == "--disable-gpu" ) ]]; then
        continue
      fi
      CHROMIUM_ARGS+=("${flag_arg}")
    done < <(python3 -c 'import json, sys; data = json.load(open(sys.argv[1], "r", encoding="utf-8")); sys.stdout.write("".join(str(x) + "\0" for x in data.get("args", [])))' "${HELPER_FLAGS_JSON}")
  fi
fi
CHROMIUM_ARGS+=("--proxy-bypass-list=<-loopback>" "--password-store=basic" "--no-first-run" "--no-default-browser-check")
if (( ${#CHROMIUM_EXT_ARGS[@]} > 0 )); then
  CHROMIUM_ARGS+=("${CHROMIUM_EXT_ARGS[@]}")
fi

# Manual on-demand diagnostic helper under WORKSPACE_USER (never spawned automatically at boot):
#   --user-data-dir="${WORKSPACE_HOME}/.config/chromium-oauth"
#   --proxy-bypass-list="<-loopback>"
#   dbus-run-session -- chromium --no-sandbox --disable-gpu --disable-dev-shm-usage "${CHROMIUM_ARGS[@]}"
cat > "${MANUAL_CHROMIUM_DIAG_PATH}" <<'MANUAL_DIAG_EOF'
#!/usr/bin/env bash
set -euo pipefail
exit 0
MANUAL_DIAG_EOF
chown root:root "${MANUAL_CHROMIUM_DIAG_PATH}"
chmod 0755 "${MANUAL_CHROMIUM_DIAG_PATH}"

# Mask /var/lib/claudedeck and /opt/claudedeck with empty 0000 tmpfs BEFORE starting any user process
# so guest applications cannot inspect /opt/claudedeck or cross-profile /var/lib/claudedeck/<otherId>
if [[ -d /var/lib/claudedeck ]]; then
  while IFS= read -r sub_mp; do
    [[ -n "${sub_mp}" ]] && umount -l "${sub_mp}" 2>/dev/null || true
  done < <(awk '$5 ~ /^\/var\/lib\/claudedeck\// {print $5}' /proc/self/mountinfo | sort -r)
  mount -t tmpfs -o mode=0000,size=4k,uid=0,gid=0 tmpfs /var/lib/claudedeck
fi
if [[ -d /opt/claudedeck ]]; then
  mount -t tmpfs -o mode=0000,size=4k,uid=0,gid=0 tmpfs /opt/claudedeck
fi

WS_XAUTH="${WS_AUTH_DIR}/Xauthority"
WS_COOKIE="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"

rm -f "${WS_XAUTH}" "${WS_XAUTH}-c" "${WS_XAUTH}-l"
install -m 0600 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" /dev/null "${WS_XAUTH}"

if command -v xauth >/dev/null 2>&1; then
  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    xauth -q -f "${WS_XAUTH}" add "${VNC_DISPLAY}" . "${WS_COOKIE}" >/dev/null 2>&1 || true
fi

wait_for_x11_socket() {
  local display_val="$1"
  local display_num="${display_val#:}"
  local sock_path="/tmp/.X11-unix/X${display_num}"
  local attempts=50
  while (( attempts > 0 )); do
    if [[ -S "${sock_path}" ]]; then
      return 0
    fi
    sleep 0.1
    attempts=$((attempts - 1))
  done
  echo "Warning: X11 socket '${sock_path}' did not become ready within 5s" >&2
  return 1
}

# Start single authenticated Xvnc display for unified WORKSPACE_USER (VncAuth with 0600 password file)
XVNC_DPI="$((96 * SCREEN_SCALE))"
XVNC_STARTED=0
if command -v Xvnc >/dev/null 2>&1; then
  if ! command -v vncpasswd >/dev/null 2>&1; then
    echo "Error: vncpasswd is required to enforce VncAuth on Xvnc display; refusing unauthenticated VNC." >&2
    exit 1
  fi

  WS_VNC_PASS="${WS_AUTH_DIR}/workspace.vncpasswd"
  # Generate 48-bit base64url VncAuth secret without head/SIGPIPE under pipefail
  generate_vnc_secret() {
    local raw
    if command -v openssl >/dev/null 2>&1; then
      raw="$(openssl rand -base64 9 | tr '+/' '-_' | tr -d '=\n')"
    else
      raw="$(head -c 9 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
    fi
    printf '%s' "${raw:0:8}"
  }
  WS_VNC_SECRET="$(generate_vnc_secret)"

  WS_VNC_SECRET_FILE="${HOST_SYNC_AUTH_DIR}/workspace.vncsecret"
  rm -f "${WS_VNC_PASS}" "${WS_VNC_SECRET_FILE}"
  install -m 0600 -o root -g root /dev/null "${WS_VNC_SECRET_FILE}"
  printf '%s\n' "${WS_VNC_SECRET}" > "${WS_VNC_SECRET_FILE}"
  chmod 0600 "${WS_VNC_SECRET_FILE}"
  install -m 0600 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" /dev/null "${WS_VNC_PASS}"
  printf '%s\n' "${WS_VNC_SECRET}" | vncpasswd -f > "${WS_VNC_PASS}"
  chown "${WORKSPACE_USER}:${WORKSPACE_USER}" "${WS_VNC_PASS}"
  chmod 0600 "${WS_VNC_PASS}"

  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    XAUTHORITY="${WS_XAUTH}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    Xvnc "${VNC_DISPLAY}" \
      -nolisten tcp \
      -auth "${WS_XAUTH}" \
      -geometry "${SCREEN_WIDTH}x${SCREEN_HEIGHT}" \
      -depth 24 \
      -dpi "${XVNC_DPI}" \
      -AcceptSetDesktopSize=1 \
      -AlwaysShared \
      -UseBlacklist=0 \
      -SendPrimary=0 \
      -SetPrimary=0 \
      -interface "${GUEST_IP}" \
      -SecurityTypes VncAuth \
      -rfbauth "${WS_VNC_PASS}" \
      -rfbport "${VNC_PORT}" > "${SESSION_LOG_DIR}/xvnc-ws.log" 2>&1 &

  XVNC_STARTED=1
fi

# Create private XDG_RUNTIME_DIR for workspaceUser BEFORE PulseAudio starts
install -d -m 0700 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "/tmp/xdg-${WORKSPACE_USER}"

# Start isolated PulseAudio with synthetic USB audio sink description for workspaceUser without shell eval
wait_for_pulse_socket() {
  local sock_path="$1"
  local attempts=10
  while (( attempts > 0 )); do
    if [[ -S "${sock_path}" ]]; then
      return 0
    fi
    sleep 0.05
    attempts=$((attempts - 1))
  done
  return 0
}

if command -v pulseaudio >/dev/null 2>&1 && command -v pactl >/dev/null 2>&1; then
  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    pulseaudio --daemonize=yes --exit-idle-time=-1 >/dev/null 2>&1 || true

  wait_for_pulse_socket "/tmp/xdg-${WORKSPACE_USER}/pulse/native"

  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    pactl load-module module-null-sink \
      "sink_name=${AUDIO_SINK_NAME}" \
      "sink_properties=device.description=${AUDIO_SINK_DESC// /_}" >/dev/null 2>&1 || true

  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    pactl set-default-sink "${AUDIO_SINK_NAME}" >/dev/null 2>&1 || true
fi

# Clear any stale Singleton* symlinks before launching Claude Desktop
runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
  rm -f \
    "${WORKSPACE_HOME}/.config/Claude/SingletonLock" \
    "${WORKSPACE_HOME}/.config/Claude/SingletonSocket" \
    "${WORKSPACE_HOME}/.config/Claude/SingletonCookie" \
    "${WORKSPACE_HOME}/.config/chromium-oauth/SingletonLock" \
    "${WORKSPACE_HOME}/.config/chromium-oauth/SingletonSocket" \
    "${WORKSPACE_HOME}/.config/chromium-oauth/SingletonCookie" 2>/dev/null || true

ensure_openbox_rc_v3() {
  local target_user="$1"
  local target_home="$2"
  local include_claude_rules="$3"
  local ob_dir="${target_home}/.config/openbox"
  local ob_rc="${ob_dir}/rc.xml"
  if [[ -L "${target_home}/.config" || -L "${ob_dir}" || -L "${ob_rc}" ]]; then
    return 0
  fi
  if [[ -f "${ob_rc}" ]] && grep -Fq "<!-- claudedeck-openbox-v3 -->" "${ob_rc}" 2>/dev/null; then
    return 0
  fi
  runuser -u "${target_user}" -- env -i HOME="${target_home}" PATH="/usr/bin:/bin" \
    mkdir -p "${ob_dir}"
  local apps_block=""
  if [[ "${include_claude_rules}" == "1" ]]; then
    apps_block='  <applications>
    <application class="com.anthropic.Claude">
      <maximized>true</maximized>
      <decor>no</decor>
    </application>
    <application class="Claude">
      <maximized>true</maximized>
      <decor>no</decor>
    </application>
  </applications>'
  else
    apps_block='  <applications/>'
  fi
  runuser -u "${target_user}" -- env -i HOME="${target_home}" PATH="/usr/bin:/bin" \
    bash -c 'cat > "$1"' -- "${ob_rc}" <<OB_V3_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!-- claudedeck-openbox-v3 -->
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <focus>
    <focusNew>yes</focusNew>
    <followMouse>no</followMouse>
    <focusLast>yes</focusLast>
    <underMouse>no</underMouse>
    <focusDelay>200</focusDelay>
    <raiseOnFocus>no</raiseOnFocus>
  </focus>
  <placement>
    <policy>Smart</policy>
    <center>yes</center>
  </placement>
  <desktops>
    <number>1</number>
    <firstdesk>1</firstdesk>
  </desktops>
  <resize>
    <drawContents>yes</drawContents>
    <popupShow>Never</popupShow>
  </resize>
  <keyboard>
    <keybind key="A-Tab">
      <action name="NextWindow">
        <finalactions>
          <action name="Focus"/>
          <action name="Raise"/>
          <action name="Unshade"/>
        </finalactions>
      </action>
    </keybind>
    <keybind key="A-S-Tab">
      <action name="PreviousWindow">
        <finalactions>
          <action name="Focus"/>
          <action name="Raise"/>
          <action name="Unshade"/>
        </finalactions>
      </action>
    </keybind>
    <keybind key="A-F4">
      <action name="Close"/>
    </keybind>
    <keybind key="A-F10">
      <action name="ToggleMaximize"/>
    </keybind>
  </keyboard>
  <mouse>
    <dragThreshold>8</dragThreshold>
    <doubleClickTime>500</doubleClickTime>
    <context name="Frame">
      <mousebind button="A-Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="A-Left" action="Drag">
        <action name="Move"/>
      </mousebind>
      <mousebind button="A-Right" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="A-Right" action="Drag">
        <action name="Resize"/>
      </mousebind>
    </context>
    <context name="Titlebar">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Move"/>
      </mousebind>
      <mousebind button="Left" action="DoubleClick">
        <action name="ToggleMaximize"/>
      </mousebind>
    </context>
    <context name="Client">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Middle" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Right" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
    </context>
    <context name="Close">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
        <action name="Unshade"/>
      </mousebind>
      <mousebind button="Left" action="Click">
        <action name="Close"/>
      </mousebind>
    </context>
    <context name="Maximize">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
        <action name="Unshade"/>
      </mousebind>
      <mousebind button="Left" action="Click">
        <action name="ToggleMaximize"/>
      </mousebind>
    </context>
    <context name="Iconify">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Click">
        <action name="Iconify"/>
      </mousebind>
    </context>
    <context name="Top">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>top</edge></action>
      </mousebind>
    </context>
    <context name="Bottom">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>bottom</edge></action>
      </mousebind>
    </context>
    <context name="Left">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>left</edge></action>
      </mousebind>
    </context>
    <context name="Right">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>right</edge></action>
      </mousebind>
    </context>
    <context name="TLCorner">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>top-left</edge></action>
      </mousebind>
    </context>
    <context name="TRCorner">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>top-right</edge></action>
      </mousebind>
    </context>
    <context name="BLCorner">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>bottom-left</edge></action>
      </mousebind>
    </context>
    <context name="BRCorner">
      <mousebind button="Left" action="Press">
        <action name="Focus"/>
        <action name="Raise"/>
      </mousebind>
      <mousebind button="Left" action="Drag">
        <action name="Resize"><edge>bottom-right</edge></action>
      </mousebind>
    </context>
  </mouse>
${apps_block}
</openbox_config>
OB_V3_EOF
}

merge_xft_dpi() {
  local target_user="$1"
  local target_home="$2"
  local target_display="$3"
  local target_xauth="$4"
  if command -v xrdb >/dev/null 2>&1; then
    printf 'Xft.dpi: %s\n' "${XVNC_DPI}" | runuser -u "${target_user}" -- env -i \
      HOME="${target_home}" \
      USER="${target_user}" \
      LOGNAME="${target_user}" \
      DISPLAY="${target_display}" \
      XAUTHORITY="${target_xauth}" \
      PATH="/usr/bin:/bin" \
      xrdb -merge >/dev/null 2>&1 || true
  fi
}

if [[ "${BROWSER_USER}" != "${WORKSPACE_USER}" && -d "${BROWSER_HOME}" ]]; then
  ensure_openbox_rc_v3 "${BROWSER_USER}" "${BROWSER_HOME}" "0"
fi

# Launch lightweight Openbox WM + D-Bus + official Claude Desktop under unified isolated workspaceUser
if [[ "${XVNC_STARTED}" -eq 1 ]]; then
  wait_for_x11_socket "${VNC_DISPLAY}" || true
  merge_xft_dpi "${WORKSPACE_USER}" "${WORKSPACE_HOME}" "${VNC_DISPLAY}" "${WS_XAUTH}"
  : > "${HOST_SYNC_AUTH_DIR}/vnc.ready"
  chmod 0600 "${HOST_SYNC_AUTH_DIR}/vnc.ready"

  # Ensure workspaceUser has version-stamped claudedeck-openbox-v3 config (focus, Alt+Tab/F4/F10, Client click pass-through, borderless Claude)
  ensure_openbox_rc_v3 "${WORKSPACE_USER}" "${WORKSPACE_HOME}" "1"

  # Pre-configure Fcitx5 + Chinese Pinyin IME (Ctrl+Space toggle) for workspaceUser without altering POSIX_LOCALE
  FCITX_CONF_DIR="${WORKSPACE_HOME}/.config/fcitx5"
  if command -v fcitx5 >/dev/null 2>&1 && [[ ! -f "${FCITX_CONF_DIR}/profile" ]]; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      mkdir -p "${FCITX_CONF_DIR}/conf"
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      bash -c 'cat > "$1"' -- "${FCITX_CONF_DIR}/profile" <<'FCITX_PROF_EOF'
[Groups/0]
Name=Default
Default Layout=us
DefaultIM=keyboard-us

[Groups/0/Items/0]
Name=keyboard-us
Layout=

[Groups/0/Items/1]
Name=pinyin
Layout=

[GroupOrder]
0=Default
FCITX_PROF_EOF
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      bash -c 'cat > "$1"' -- "${FCITX_CONF_DIR}/config" <<'FCITX_CFG_EOF'
[Hotkey]
TriggerKeys=
EnumerateWithTriggerKeys=True
AltTriggerKeys=

[Hotkey/TriggerKeys]
0=Control+space

[Behavior]
ActiveByDefault=False
ShareInputState=No
PreeditEnabledByDefault=True
ShowInputMethodInformation=True
FCITX_CFG_EOF
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      bash -c 'cat > "$1"' -- "${FCITX_CONF_DIR}/conf/classicui.conf" <<'FCITX_UI_EOF'
Vertical Candidate List=False
PerScreenDPI=True
Font="Noto Sans CJK SC 13"
MenuFont="Noto Sans CJK SC 13"
Theme=default-dark
FCITX_UI_EOF
  fi

  # Start clean dark backdrop + Openbox WM inside workspace Xvnc display
  if command -v xsetroot >/dev/null 2>&1; then
    runuser -u "${WORKSPACE_USER}" -- env -i \
      HOME="${WORKSPACE_HOME}" \
      USER="${WORKSPACE_USER}" \
      LOGNAME="${WORKSPACE_USER}" \
      DISPLAY="${VNC_DISPLAY}" \
      XAUTHORITY="${WS_XAUTH}" \
      PATH="/usr/bin:/bin" \
      xsetroot -solid '#1c1c1e' >/dev/null 2>&1 || true
  fi

  if command -v openbox >/dev/null 2>&1; then
    runuser -u "${WORKSPACE_USER}" -- env -i \
      HOME="${WORKSPACE_HOME}" \
      USER="${WORKSPACE_USER}" \
      LOGNAME="${WORKSPACE_USER}" \
      DISPLAY="${VNC_DISPLAY}" \
      XAUTHORITY="${WS_XAUTH}" \
      PATH="${CLEAN_GUEST_PATH}" \
      TZ="${TZ_IANA}" \
      LANG="${POSIX_LOCALE}" \
      LC_ALL="${POSIX_LOCALE}" \
      openbox >/dev/null 2>&1 &
  fi
fi

if command -v claude-desktop >/dev/null 2>&1; then
  # Write root-owned workspace session launcher that initializes & unlocks a persistent per-profile
  # AES-encrypted GNOME Keyring (`login.keyring` as `default` collection, Locked=0) over D-Bus
  # before launching Fcitx5 and official Linux Claude Desktop (so Electron safeStorage selects gnome_libsecret).
  DESKTOP_LAUNCHER_PATH="${GUEST_HELPERS_DIR}/desktop-session-launch"
  cat > "${DESKTOP_LAUNCHER_PATH}" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -euo pipefail
export CLAUDE_VM_OPEN_SOURCE="claude-desktop"
export GTK_USE_PORTAL="0"
mkdir -p "${XDG_RUNTIME_DIR}"
chmod 0700 "${XDG_RUNTIME_DIR}"
if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" && ! -L "${XDG_RUNTIME_DIR}/bus-address" ]]; then
  (
    umask 077
    printf '%s\n' "${DBUS_SESSION_BUS_ADDRESS}" > "${XDG_RUNTIME_DIR}/bus-address"
  )
  chmod 0600 "${XDG_RUNTIME_DIR}/bus-address" 2>/dev/null || true
fi
if command -v dbus-update-activation-environment >/dev/null 2>&1; then
  dbus-update-activation-environment \
    DISPLAY XAUTHORITY HOME USER LOGNAME PATH BROWSER CLAUDE_VM_OPEN_SOURCE GTK_USE_PORTAL \
    XDG_CURRENT_DESKTOP DESKTOP_SESSION XDG_SESSION_TYPE XDG_RUNTIME_DIR \
    GTK_IM_MODULE QT_IM_MODULE XMODIFIERS SDL_IM_MODULE \
    HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NO_PROXY no_proxy >/dev/null 2>&1 || true
fi
if command -v gnome-keyring-daemon >/dev/null 2>&1; then
  KR_DIR="${HOME}/.local/share/keyrings"
  KR_KEY_FILE="${KR_DIR}/.keyring-unlock"
  mkdir -p "${KR_DIR}"
  chmod 0700 "${KR_DIR}"
  if [[ -f "${KR_DIR}/.claudedeck-unlock" && ! -f "${KR_DIR}/.keyring-unlock" ]]; then
    mv -f "${KR_DIR}/.claudedeck-unlock" "${KR_DIR}/.keyring-unlock"
  fi
  if [[ ! -s "${KR_KEY_FILE}" ]]; then
    # Remove any legacy empty-password/unlinked login.keyring so --unlock creates a clean unlocked default collection
    rm -f "${KR_DIR}/login.keyring" "${KR_DIR}/default"
    (
      umask 077
      od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "${KR_KEY_FILE}"
      printf '\n' >> "${KR_KEY_FILE}"
    )
    chmod 0600 "${KR_KEY_FILE}"
  fi
  KR_OUT="$(gnome-keyring-daemon --unlock --daemonize --components=secrets < "${KR_KEY_FILE}" 2>/dev/null || true)"
  while IFS='=' read -r kr_k kr_v; do
    case "${kr_k}" in
      GNOME_KEYRING_CONTROL|SSH_AUTH_SOCK)
        export "${kr_k}=${kr_v}"
        ;;
    esac
  done <<< "${KR_OUT}"
  sleep 0.2
fi
if command -v fcitx5 >/dev/null 2>&1; then
  fcitx5 -d --disable=wayland >/dev/null 2>&1 || true
  sleep 0.3
fi
cd /workspace/projects
STOP_REQUESTED=0
CLAUDE_CHILD_PID=""
BACKOFF_SLEEP_PID=""
trap 'STOP_REQUESTED=1; if [[ -n "${BACKOFF_SLEEP_PID}" ]]; then kill -TERM "${BACKOFF_SLEEP_PID}" 2>/dev/null || true; wait "${BACKOFF_SLEEP_PID}" 2>/dev/null || true; fi; if [[ -n "${CLAUDE_CHILD_PID}" ]]; then kill -TERM "${CLAUDE_CHILD_PID}" 2>/dev/null || true; wait "${CLAUDE_CHILD_PID}" 2>/dev/null || true; fi; exit 0' TERM INT HUP
rm -f "${HOME}/.config/Claude/SingletonLock" "${HOME}/.config/Claude/SingletonSocket" "${HOME}/.config/Claude/SingletonCookie" 2>/dev/null || true
RESPAWN_BACKOFF=1
while (( STOP_REQUESTED == 0 )); do
  LAUNCH_START="${SECONDS}"
  # Official Linux claude-desktop refuses to start if debugging (--remote-debugging-*) or network-override switches are present.
  claude-desktop --no-sandbox --disable-gpu --disable-dev-shm-usage --force-device-scale-factor="${SCREEN_SCALE}" &
  CLAUDE_CHILD_PID=$!
  wait "${CLAUDE_CHILD_PID}" || true
  CLAUDE_CHILD_PID=""
  (( STOP_REQUESTED == 1 )) && break
  LAUNCH_ELAPSED=$(( SECONDS - LAUNCH_START ))
  if (( LAUNCH_ELAPSED >= 5 )); then
    RESPAWN_BACKOFF=1
    SLEEP_SECS=1
  else
    SLEEP_SECS="${RESPAWN_BACKOFF}"
    case "${RESPAWN_BACKOFF}" in
      1) RESPAWN_BACKOFF=2 ;;
      2) RESPAWN_BACKOFF=5 ;;
      *) RESPAWN_BACKOFF=15 ;;
    esac
  fi
  sleep "${SLEEP_SECS}" &
  BACKOFF_SLEEP_PID=$!
  wait "${BACKOFF_SLEEP_PID}" 2>/dev/null || true
  BACKOFF_SLEEP_PID=""
done
LAUNCHER_EOF
  chown root:root "${DESKTOP_LAUNCHER_PATH}"
  chmod 0755 "${DESKTOP_LAUNCHER_PATH}"

  # Create private XDG_RUNTIME_DIR before dbus-run-session starts
  install -d -m 0700 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "/tmp/xdg-${WORKSPACE_USER}"

  # Official Linux claude-desktop rejects --proxy-server/--host-resolver-rules CLI overrides;
  # proxy routing is enforced via HTTP_PROXY/HTTPS_PROXY/ALL_PROXY + fail-closed nftables policy drop.
  # CRITICAL: Use XDG_CURRENT_DESKTOP=XFCE (NOT GNOME!) so Chromium BOTH selects gnome_libsecret
  # for Electron safeStorage AND honors HTTP_PROXY/HTTPS_PROXY env vars instead of GNOME GSettings.
  if command -v dbus-run-session >/dev/null 2>&1; then
    runuser -u "${WORKSPACE_USER}" -- env -i \
      HOME="${WORKSPACE_HOME}" \
      USER="${WORKSPACE_USER}" \
      LOGNAME="${WORKSPACE_USER}" \
      DISPLAY="${VNC_DISPLAY}" \
      XAUTHORITY="${WS_XAUTH}" \
      BROWSER="${OPEN_URL_PATH}" \
      CLAUDE_VM_OPEN_SOURCE="claude-desktop" \
      GTK_USE_PORTAL="0" \
      XDG_CURRENT_DESKTOP="XFCE" \
      DESKTOP_SESSION="xfce" \
      XDG_SESSION_TYPE="x11" \
      SCREEN_SCALE="${SCREEN_SCALE}" \
      GTK_IM_MODULE="fcitx" \
      QT_IM_MODULE="fcitx" \
      XMODIFIERS="@im=fcitx" \
      SDL_IM_MODULE="fcitx" \
      GLFW_IM_MODULE="ibus" \
      XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}" \
      PATH="${CLEAN_GUEST_PATH}" \
      TZ="${TZ_IANA}" \
      LANG="${POSIX_LOCALE}" \
      LC_ALL="${POSIX_LOCALE}" \
      HTTP_PROXY="${PROXY_HTTP_URL}" \
      HTTPS_PROXY="${PROXY_HTTP_URL}" \
      ALL_PROXY="${PROXY_SOCKS_URL}" \
      http_proxy="${PROXY_HTTP_URL}" \
      https_proxy="${PROXY_HTTP_URL}" \
      all_proxy="${PROXY_SOCKS_URL}" \
      NO_PROXY="127.0.0.1,localhost" \
      no_proxy="127.0.0.1,localhost" \
      dbus-run-session -- "${DESKTOP_LAUNCHER_PATH}" \
      > "${SESSION_LOG_DIR}/claude-desktop.log" 2>&1 &
  else
    runuser -u "${WORKSPACE_USER}" -- env -i \
      HOME="${WORKSPACE_HOME}" \
      USER="${WORKSPACE_USER}" \
      LOGNAME="${WORKSPACE_USER}" \
      DISPLAY="${VNC_DISPLAY}" \
      XAUTHORITY="${WS_XAUTH}" \
      BROWSER="${OPEN_URL_PATH}" \
      CLAUDE_VM_OPEN_SOURCE="claude-desktop" \
      GTK_USE_PORTAL="0" \
      XDG_CURRENT_DESKTOP="XFCE" \
      DESKTOP_SESSION="xfce" \
      XDG_SESSION_TYPE="x11" \
      SCREEN_SCALE="${SCREEN_SCALE}" \
      GTK_IM_MODULE="fcitx" \
      QT_IM_MODULE="fcitx" \
      XMODIFIERS="@im=fcitx" \
      SDL_IM_MODULE="fcitx" \
      XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}" \
      PATH="${CLEAN_GUEST_PATH}" \
      TZ="${TZ_IANA}" \
      LANG="${POSIX_LOCALE}" \
      LC_ALL="${POSIX_LOCALE}" \
      HTTP_PROXY="${PROXY_HTTP_URL}" \
      HTTPS_PROXY="${PROXY_HTTP_URL}" \
      ALL_PROXY="${PROXY_SOCKS_URL}" \
      http_proxy="${PROXY_HTTP_URL}" \
      https_proxy="${PROXY_HTTP_URL}" \
      all_proxy="${PROXY_SOCKS_URL}" \
      NO_PROXY="127.0.0.1,localhost" \
      no_proxy="127.0.0.1,localhost" \
      "${DESKTOP_LAUNCHER_PATH}" \
      > "${SESSION_LOG_DIR}/claude-desktop.log" 2>&1 &
  fi
  if command -v python3 >/dev/null 2>&1; then
    STREAM_HELPER_PATH="${GUEST_HELPERS_DIR}/claude-stream-watcher.py"
    cat > "${STREAM_HELPER_PATH}" <<'STREAM_PY_EOF'
import base64
import datetime
import hashlib
import json
import os
import socket
import struct
import time
import urllib.parse
import urllib.request

DEBUG_TARGETS_URL = "http://127.0.0.1:9229/json"
POLL_INTERVAL_SEC = 1.5
MAX_STREAM_BYTES = 2 * 1024 * 1024
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

DOM_READER_EXPR = """(() => {
  const nodes = document.querySelectorAll('[data-is-streaming], .font-claude-message, .font-claude-response, [data-testid*="assistant"]');
  if (!nodes || nodes.length === 0) return null;
  const last = nodes[nodes.length - 1];
  const text = String(last.innerText || last.textContent || "").trim();
  if (!text) return null;
  const streamingAttr = last.getAttribute("data-is-streaming");
  const isStreaming = streamingAttr === "true" || Boolean(last.closest('[data-is-streaming="true"]')) || Boolean(document.querySelector('[data-is-streaming="true"]'));
  const pathPart = (location.pathname || "/").replace(/[^A-Za-z0-9_-]/g, "_").slice(-32);
  const msgId = last.getAttribute("data-message-id") || ("idx-" + String(nodes.length));
  return JSON.stringify({
    turnId: "turn-" + pathPart + "-" + msgId,
    text,
    isFinal: !isStreaming
  });
})()"""


def recv_exact(sock, count):
    chunks = []
    rem = count
    while rem > 0:
        part = sock.recv(rem)
        if not part:
            raise EOFError("closed")
        chunks.append(part)
        rem -= len(part)
    return b"".join(chunks)


def read_ws_frame(sock):
    hdr = recv_exact(sock, 2)
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(sock, 8))[0]
    mask_key = recv_exact(sock, 4) if masked else b""
    payload = recv_exact(sock, length) if length > 0 else b""
    if masked:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return opcode, payload


def send_ws_text(sock, text):
    raw = text.encode("utf-8")
    mask_key = os.urandom(4)
    n = len(raw)
    if n < 126:
        header = struct.pack("!BB", 0x81, 0x80 | n)
    elif n < 65536:
        header = struct.pack("!BBH", 0x81, 0x80 | 126, n)
    else:
        header = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
    masked_data = bytes(b ^ mask_key[i & 3] for i, b in enumerate(raw))
    sock.sendall(header + mask_key + masked_data)


def query_latest_turn(ws_url):
    parsed = urllib.parse.urlparse(ws_url)
    if not (parsed.scheme == "ws" and parsed.hostname == "127.0.0.1" and parsed.port == 9229):
        return None
    port = 9229
    path = parsed.path or "/"
    if parsed.query:
        path = path + "?" + parsed.query
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
        sock.settimeout(2.0)
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp and len(resp) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                return None
            resp += chunk
        if b" 101 " not in resp.split(b"\r\n", 1)[0]:
            return None
        cdp_msg = json.dumps({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": DOM_READER_EXPR,
                "returnByValue": True,
            },
        })
        send_ws_text(sock, cdp_msg)
        for _ in range(6):
            opcode, data = read_ws_frame(sock)
            if opcode == 0x8:
                return None
            if opcode == 0x9:
                continue
            if opcode == 0x1:
                msg = json.loads(data.decode("utf-8", errors="replace"))
                if msg.get("id") == 1:
                    val = ((msg.get("result") or {}).get("result") or {}).get("value")
                    return json.loads(val) if isinstance(val, str) and val else None
    return None


def append_jsonl_event(stream_file, record):
    cache_dir = os.path.dirname(stream_file)
    if os.path.islink(cache_dir):
        return
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    if os.path.islink(stream_file):
        return
    try:
        if os.path.exists(stream_file) and os.path.getsize(stream_file) > MAX_STREAM_BYTES:
            rotated = stream_file + ".1"
            if not os.path.islink(rotated):
                os.replace(stream_file, rotated)
                os.chmod(rotated, 0o600)
    except OSError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(stream_file, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def main():
    home_dir = os.environ.get("HOME", "")
    if not home_dir or os.path.islink(home_dir):
        return
    # Maps via bind-mount to ${PROFILE_STATE_DIR}/homes/ws/.cache/claudedeck-stream.jsonl
    stream_file = os.path.join(home_dir, ".cache", "claudedeck-stream.jsonl")
    last_state = None
    while True:
        try:
            with NO_PROXY_OPENER.open(DEBUG_TARGETS_URL, timeout=1.5) as resp:
                targets = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(targets, list):
                for tgt in targets:
                    if not isinstance(tgt, dict) or tgt.get("type") != "page":
                        continue
                    page_url = str(tgt.get("url") or "")
                    ws_url = str(tgt.get("webSocketDebuggerUrl") or "")
                    parsed = urllib.parse.urlparse(ws_url)
                    if "claude.ai" not in page_url or not (
                        parsed.scheme == "ws"
                        and parsed.hostname == "127.0.0.1"
                        and parsed.port == 9229
                    ):
                        continue
                    turn = query_latest_turn(ws_url)
                    if isinstance(turn, dict) and turn.get("turnId") and turn.get("text"):
                        cur_state = (str(turn["turnId"]), str(turn["text"]), bool(turn.get("isFinal", False)))
                        if cur_state != last_state:
                            last_state = cur_state
                            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
                            append_jsonl_event(stream_file, {
                                "turnId": cur_state[0],
                                "text": cur_state[1],
                                "isFinal": cur_state[2],
                                "updatedAt": now_iso,
                            })
                        break
        except Exception:
            time.sleep(5.0)
            continue
        time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    main()
STREAM_PY_EOF
    chown root:root "${STREAM_HELPER_PATH}"
    chmod 0755 "${STREAM_HELPER_PATH}"
    runuser -u "${WORKSPACE_USER}" -- env -i \
      HOME="${WORKSPACE_HOME}" \
      USER="${WORKSPACE_USER}" \
      LOGNAME="${WORKSPACE_USER}" \
      PATH="/usr/local/bin:/usr/bin:/bin" \
      TZ="${TZ_IANA}" \
      LANG="${POSIX_LOCALE}" \
      LC_ALL="${POSIX_LOCALE}" \
      python3 -u "${STREAM_HELPER_PATH}" > "${SESSION_LOG_DIR}/claude-stream.log" 2>&1 &
  fi
fi

: > "${HOST_SYNC_AUTH_DIR}/boot.ready"
chmod 0600 "${HOST_SYNC_AUTH_DIR}/boot.ready"
umount "${HOST_SYNC_AUTH_DIR}" 2>/dev/null || true
rmdir "${HOST_SYNC_AUTH_DIR}" 2>/dev/null || true

# Keep PID 1 of the profile namespace alive with a scrubbed environment and active zombie reaping
if command -v tini >/dev/null 2>&1; then
  exec env -i PATH="/usr/bin:/bin" tini -s -- /bin/sleep infinity
elif command -v python3 >/dev/null 2>&1; then
  exec env -i PATH="/usr/bin:/bin" python3 -c 'import os, signal, sys
def reap(*_):
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if pid <= 0:
                break
        except ChildProcessError:
            break
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
signal.signal(signal.SIGCHLD, reap)
reap()
while True:
    signal.pause()
    reap()'
else
  exec env -i PATH="/usr/bin:/bin" sleep infinity
fi
INNER_EOF

chmod 0700 "${INNER_SCRIPT}"

rm -f "${PROFILE_AUTH_DIR}/boot.ready" "${PROFILE_AUTH_DIR}/vnc.ready" "${PROFILE_AUTH_DIR}/workspace.vncsecret"

nohup ip netns exec "${NETNS_NAME}" \
  env -i \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    PROFILE_ID="${PROFILE_ID}" \
    PROFILE_STATE_DIR="${PROFILE_STATE_DIR}" \
    PROFILE_AUTH_DIR="${PROFILE_AUTH_DIR}" \
    ETC_OVERLAY_DIR="${ETC_OVERLAY_DIR}" \
    RUN_LOG_DIR="${RUN_LOG_DIR}" \
    ZONEINFO_PATH="${ZONEINFO_PATH}" \
    GUEST_HOSTNAME="${GUEST_HOSTNAME}" \
    GUEST_IP="${GUEST_IP}" \
    PROXY_GATEWAY_IP="${PROXY_GATEWAY_IP}" \
    PROXY_PORT="${PROXY_PORT}" \
    TZ_IANA="${TZ_IANA}" \
    POSIX_LOCALE="${POSIX_LOCALE}" \
    BROWSER_LANG="${BROWSER_LANG}" \
    WORKSPACE_USER="${WORKSPACE_USER}" \
    WORKSPACE_HOME="${WORKSPACE_HOME}" \
    BROWSER_USER="${BROWSER_USER}" \
    BROWSER_HOME="${BROWSER_HOME}" \
    AUDIO_SINK_NAME="${AUDIO_SINK_NAME}" \
    AUDIO_SINK_DESC="${AUDIO_SINK_DESC}" \
    SCREEN_WIDTH="${SCREEN_WIDTH}" \
    SCREEN_HEIGHT="${SCREEN_HEIGHT}" \
    SCREEN_SCALE="${SCREEN_SCALE}" \
    WEBGL_POLICY="${WEBGL_POLICY}" \
    VNC_DISPLAY="${VNC_DISPLAY}" \
    VNC_PORT="${VNC_PORT}" \
    BROWSER_VNC_DISPLAY="${BROWSER_VNC_DISPLAY}" \
    BROWSER_VNC_PORT="${BROWSER_VNC_PORT}" \
    CHROMIUM_FLAGS_PATH="${CHROMIUM_FLAGS_PATH}" \
  unshare --ipc --uts --mount --pid --fork --mount-proc --kill-child=SIGKILL "${INNER_SCRIPT}" \
  > "${RUN_LOG_DIR}/namespace.log" 2>&1 &

NS_BG_PID=$!
echo "${NS_BG_PID}" > "${RUNTIME_PID_DIR}/namespace.pid"

# Wait for inner namespace bootstrap (code-shell + mounts, plus Xvnc + VncAuth secret when Xvnc is installed)
HAS_XVNC=0
if command -v Xvnc >/dev/null 2>&1; then
  HAS_XVNC=1
fi

boot_wait_attempts=100
while (( boot_wait_attempts > 0 )); do
  if ! kill -0 "${NS_BG_PID}" 2>/dev/null; then
    break
  fi
  if [[ "$(cat "/proc/${NS_BG_PID}/stat" 2>/dev/null || true)" == *") Z "* ]]; then
    break
  fi
  if [[ -f "${PROFILE_AUTH_DIR}/boot.ready" ]]; then
    if (( HAS_XVNC == 0 )) || [[ -f "${PROFILE_AUTH_DIR}/vnc.ready" && -s "${PROFILE_AUTH_DIR}/workspace.vncsecret" ]]; then
      break
    fi
  fi
  sleep 0.1
  boot_wait_attempts=$((boot_wait_attempts - 1))
done

if ! kill -0 "${NS_BG_PID}" 2>/dev/null || [[ "$(cat "/proc/${NS_BG_PID}/stat" 2>/dev/null || true)" == *") Z "* ]]; then
  echo "Error: isolated profile namespace exited prematurely during bootstrap (see ${RUN_LOG_DIR}/namespace.log)" >&2
  cleanup_failed_bootstrap
  exit 1
fi

if (( HAS_XVNC == 1 )) && [[ ! -f "${PROFILE_AUTH_DIR}/vnc.ready" || ! -s "${PROFILE_AUTH_DIR}/workspace.vncsecret" ]]; then
  echo "Error: isolated Xvnc did not become ready within 10s (see ${RUN_LOG_DIR}/namespace.log)" >&2
  cleanup_failed_bootstrap
  exit 1
fi

if [[ ! -f "${PROFILE_AUTH_DIR}/boot.ready" ]]; then
  echo "Error: isolated profile namespace did not finish booting within 10s (see ${RUN_LOG_DIR}/namespace.log)" >&2
  cleanup_failed_bootstrap
  exit 1
fi

NS_INNER_PID="$(pgrep -P "${NS_BG_PID}" 2>/dev/null | head -n 1 || ps -o pid= --ppid "${NS_BG_PID}" 2>/dev/null | awk 'NR==1{print $1}' || true)"
if [[ "${NS_INNER_PID}" =~ ^[0-9]+$ && "${NS_INNER_PID}" -gt 1 ]]; then
  echo "${NS_INNER_PID}" > "${RUNTIME_PID_DIR}/ns-inner.pid"
fi

if (( HAS_XVNC == 1 )) && command -v socat >/dev/null 2>&1; then
  nohup socat \
    "TCP-LISTEN:${VNC_PORT},bind=127.0.0.1,reuseaddr,fork" \
    "TCP:${GUEST_IP}:${VNC_PORT}" \
    > "${RUN_LOG_DIR}/socat-vnc.log" 2>&1 &
  SOCAT_VNC_PID=$!
  echo "${SOCAT_VNC_PID}" > "${RUNTIME_PID_DIR}/socat-vnc.pid"
fi

BOOTSTRAP_COMPLETE=1
echo "Profile ${PROFILE_ID} namespace ${NETNS_NAME} started (PID $(cat "${RUNTIME_PID_DIR}/namespace.pid"))."

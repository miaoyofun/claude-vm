#!/usr/bin/env bash
# ClaudeDeck Guest Profile Namespace & Anti-Correlation Bootstrap (Debian 13)
#
# Creates an isolated per-profile Linux network/UTS/mount/PID namespace inside the
# Debian 13 base VM, loads the fail-closed nftables firewall + DNS :53 DNAT BEFORE
# starting any user process, binds synthetic machine identity + proxy-aligned
# timezone/locale files, isolates workspaceUser vs browserUser across separate X11
# Xvnc displays with independent 0600 .Xauthority cookies, configures a realistic
# USB PulseAudio sink, and launches Chromium (reading chromium-flags.json) + Claude
# Desktop + Claude Code workspace wrapper using runuser without shell interpolation.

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
  BROWSER_USER
  BROWSER_HOME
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

# Derive safe non-colliding defaults if optional guest IP, browser VNC, or chromium flags path were omitted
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

if [[ "${WORKSPACE_USER}" == "${BROWSER_USER}" || "${WORKSPACE_HOME}" == "${BROWSER_HOME}" ]]; then
  echo "Error: WORKSPACE_USER and BROWSER_USER must be distinct isolated accounts" >&2
  exit 2
fi

if [[ "${VNC_DISPLAY}" == "${BROWSER_VNC_DISPLAY}" || "${VNC_PORT}" == "${BROWSER_VNC_PORT}" ]]; then
  echo "Error: workspace and browser X11/VNC displays must be isolated" >&2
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

if [[ ! -f "${CHROMIUM_FLAGS_PATH}" ]]; then
  echo "Error: Chromium flags config '${CHROMIUM_FLAGS_PATH}' missing; aborting" >&2
  exit 1
fi

# 1. Create isolated Linux users with mode 0700 homes so browser and workspace cannot cross-read
#    Never run recursive chown as root inside user-writable home directories.
if ! id -u "${WORKSPACE_USER}" >/dev/null 2>&1; then
  useradd --create-home --home-dir "${WORKSPACE_HOME}" --shell /bin/bash --user-group "${WORKSPACE_USER}"
fi
chmod 0700 "${WORKSPACE_HOME}"
chown -h "${WORKSPACE_USER}:${WORKSPACE_USER}" "${WORKSPACE_HOME}"

if ! id -u "${BROWSER_USER}" >/dev/null 2>&1; then
  useradd --create-home --home-dir "${BROWSER_HOME}" --shell /bin/bash --user-group "${BROWSER_USER}"
fi
chmod 0700 "${BROWSER_HOME}"
chown -h "${BROWSER_USER}:${BROWSER_USER}" "${BROWSER_HOME}"

# 2. Prepare synthetic /etc identity, root-owned helper bin dir, and geo-aligned time/DNS files
ETC_OVERLAY_DIR="${PROFILE_STATE_DIR}/etc"
RUN_LOG_DIR="${PROFILE_STATE_DIR}/logs"
PROFILE_BIN_DIR="${PROFILE_STATE_DIR}/bin"
PROFILE_AUTH_DIR="${PROFILE_STATE_DIR}/auth"
mkdir -p "${ETC_OVERLAY_DIR}" "${RUN_LOG_DIR}" /workspace/projects
install -d -m 0755 -o root -g root "${PROFILE_BIN_DIR}"
install -d -m 0711 -o root -g root "${PROFILE_AUTH_DIR}"
chmod 0711 /var/lib/claudedeck "${PROFILE_STATE_DIR}"
chmod 0755 "${ETC_OVERLAY_DIR}" /workspace
chown "root:${WORKSPACE_USER}" /workspace/projects
chmod 0750 /workspace/projects
chmod 0700 "${RUN_LOG_DIR}"

printf '%s\n' "${MACHINE_ID}" > "${ETC_OVERLAY_DIR}/machine-id"
printf '%s\n' "${GUEST_HOSTNAME}" > "${ETC_OVERLAY_DIR}/hostname"
printf '%s\n' "${TZ_IANA}" > "${ETC_OVERLAY_DIR}/timezone"
printf '127.0.0.1\tlocalhost\n127.0.1.1\t%s\n' "${GUEST_HOSTNAME}" > "${ETC_OVERLAY_DIR}/hosts"
printf 'nameserver %s\noptions edns0 trust-ad single-request\n' "${PROXY_GATEWAY_IP}" > "${ETC_OVERLAY_DIR}/resolv.conf"
cp -L "${ZONEINFO_PATH}" "${ETC_OVERLAY_DIR}/localtime"
chmod 0644 \
  "${ETC_OVERLAY_DIR}/machine-id" \
  "${ETC_OVERLAY_DIR}/hostname" \
  "${ETC_OVERLAY_DIR}/timezone" \
  "${ETC_OVERLAY_DIR}/hosts" \
  "${ETC_OVERLAY_DIR}/resolv.conf" \
  "${ETC_OVERLAY_DIR}/localtime"

# 3. Tear down any previous namespace/forwarder PIDs for this profile cleanly
#    PIDs are tracked in /run/claudedeck/${PROFILE_ID} so re-staging /var/lib/claudedeck/${PROFILE_ID}
#    never orphans prior socat forwarders or namespace processes.
RUNTIME_PID_DIR="/run/claudedeck/${PROFILE_ID}"
install -d -m 0700 -o root -g root /run/claudedeck "${RUNTIME_PID_DIR}"
for pid_root in "${RUNTIME_PID_DIR}" "${PROFILE_STATE_DIR}"; do
  for prev_pid_name in namespace.pid socat-proxy.pid socat-vnc.pid ns-inner.pid; do
    prev_pid_file="${pid_root}/${prev_pid_name}"
    if [[ -f "${prev_pid_file}" ]]; then
      prev_pid="$(cat "${prev_pid_file}" 2>/dev/null || true)"
      if [[ "${prev_pid}" =~ ^[0-9]+$ ]]; then
        pkill -KILL -P "${prev_pid}" 2>/dev/null || true
        kill -KILL "${prev_pid}" 2>/dev/null || true
      fi
      rm -f "${prev_pid_file}"
    fi
  done
done

# Create clean network namespace, attach veth directly inside netns (never colliding with root eth0),
# disable IPv6, and load fail-closed nftables + DNS :53 DNAT
if ip netns list | awk '{print $1}' | grep -Fxq "${NETNS_NAME}"; then
  for ns_pid in $(ip netns pids "${NETNS_NAME}" 2>/dev/null || true); do
    if [[ "${ns_pid}" =~ ^[0-9]+$ ]]; then
      kill -KILL "${ns_pid}" 2>/dev/null || true
    fi
  done
  ip netns del "${NETNS_NAME}"
fi
if ip link show "${VETH_HOST}" >/dev/null 2>&1; then
  ip link del "${VETH_HOST}"
fi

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

# Start fail-closed VM-root socat bridge for dedicated profile proxy (socat-vnc starts once Xvnc is ready)
if command -v socat >/dev/null 2>&1 && [[ -n "${HOST_PROXY_UPSTREAM}" ]]; then
  nohup socat \
    "TCP-LISTEN:${PROXY_PORT},bind=${PROXY_GATEWAY_IP},reuseaddr,fork" \
    "TCP:${HOST_PROXY_UPSTREAM}:${PROXY_PORT}" \
    > "${RUN_LOG_DIR}/socat-proxy.log" 2>&1 &
  SOCAT_PROXY_PID=$!
  echo "${SOCAT_PROXY_PID}" > "${RUNTIME_PID_DIR}/socat-proxy.pid"
  echo "${SOCAT_PROXY_PID}" > "${PROFILE_STATE_DIR}/socat-proxy.pid"
fi

# 4. Write inner namespace init payload executed under unshare --uts --mount --pid --fork --mount-proc --kill-child=SIGKILL
INNER_SCRIPT="${PROFILE_STATE_DIR}/ns-inner-boot.sh"
cat > "${INNER_SCRIPT}" <<'INNER_EOF'
#!/usr/bin/env bash
set -euo pipefail

mount --make-rprivate /
if ! mountpoint -q /proc 2>/dev/null; then
  mount -t proc proc /proc
fi

# Give each profile namespace a clean, isolated /tmp (prevents stale X11 locks and cross-profile /tmp leaks)
mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp
mkdir -p -m 1777 /tmp/.X11-unix /tmp/.ICE-unix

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

safe_bind_etc "${ETC_OVERLAY_DIR}/machine-id" /etc/machine-id
safe_bind_etc "${ETC_OVERLAY_DIR}/hostname" /etc/hostname
safe_bind_etc "${ETC_OVERLAY_DIR}/timezone" /etc/timezone
safe_bind_etc "${ETC_OVERLAY_DIR}/hosts" /etc/hosts
safe_bind_etc "${ETC_OVERLAY_DIR}/resolv.conf" /etc/resolv.conf
safe_bind_etc "${ETC_OVERLAY_DIR}/localtime" /etc/localtime

hostname "${GUEST_HOSTNAME}"

# Bind ONLY this profile's authorized project directories into a private /workspace/projects tmpfs
# Uses bindfs when available so guest workspaceUser owns the mounted project cleanly with zero host UID/username leak
PROFILE_MOUNTS_ROOT="/var/lib/claudedeck/mounts/${PROFILE_ID}"
WS_GID="$(id -g "${WORKSPACE_USER}")"
mkdir -p /workspace/projects
if [[ -d "${PROFILE_MOUNTS_ROOT}" ]]; then
  mount -t tmpfs -o "mode=0750,uid=0,gid=${WS_GID}" tmpfs /workspace/projects
  for mount_src in "${PROFILE_MOUNTS_ROOT}"/*; do
    if [[ -d "${mount_src}" && ! -L "${mount_src}" ]]; then
      alias_name="$(basename "${mount_src}")"
      mkdir -p "/workspace/projects/${alias_name}"
      if command -v bindfs >/dev/null 2>&1 && [[ -c /dev/fuse ]]; then
        if ! bindfs --force-user="${WORKSPACE_USER}" --force-group="${WORKSPACE_USER}" \
          -o allow_other,default_permissions \
          "${mount_src}" "/workspace/projects/${alias_name}" 2>/dev/null; then
          mount --bind "${mount_src}" "/workspace/projects/${alias_name}"
        fi
      else
        mount --bind "${mount_src}" "/workspace/projects/${alias_name}"
      fi
    fi
  done
fi

PROXY_HTTP_URL="http://${PROXY_GATEWAY_IP}:${PROXY_PORT}"
PROXY_SOCKS_URL="socks5h://${PROXY_GATEWAY_IP}:${PROXY_PORT}"

PROFILE_BIN_DIR="${PROFILE_STATE_DIR}/bin"
PROFILE_AUTH_DIR="${PROFILE_STATE_DIR}/auth"
WS_AUTH_DIR="${PROFILE_AUTH_DIR}/ws"
BR_AUTH_DIR="${PROFILE_AUTH_DIR}/br"
install -d -m 0755 -o root -g root "${PROFILE_BIN_DIR}"
install -d -m 0711 -o root -g root "${PROFILE_AUTH_DIR}"
install -d -m 0700 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "${WS_AUTH_DIR}"
install -d -m 0700 -o "${BROWSER_USER}" -g "${BROWSER_USER}" "${BR_AUTH_DIR}"

# Write clean-room wrapper for Claude Code CLI in root-owned PROFILE_STATE_DIR/bin (never inside WORKSPACE_HOME)
# When invoked from the Lima VM root namespace via `sudo -n`, enters this profile's mount/UTS/net namespaces first.
CODE_WRAPPER_PATH="${PROFILE_BIN_DIR}/claudedeck-code-shell"
cat > "${CODE_WRAPPER_PATH}" <<WRAPPER_EOF
#!/usr/bin/env bash
set -euo pipefail
if [[ "\$(id -u)" -eq 0 && -z "\${CLAUDEVM_IN_NS:-}" && -f "${PROFILE_STATE_DIR}/namespace.pid" ]]; then
  PARENT_PID="\$(cat "${PROFILE_STATE_DIR}/namespace.pid" 2>/dev/null || true)"
  CHILD_PID="\$(ps -o pid= --ppid "\${PARENT_PID}" 2>/dev/null | awk 'NR==1{print \$1}' || true)"
  TARGET_PID="\${CHILD_PID:-\${PARENT_PID}}"
  if [[ "\${TARGET_PID}" =~ ^[0-9]+$ ]] && kill -0 "\${TARGET_PID}" 2>/dev/null; then
    exec nsenter --target "\${TARGET_PID}" --mount --uts --net -- \
      env -i CLAUDEVM_IN_NS=1 PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
      "${CODE_WRAPPER_PATH}" "\$@"
  fi
fi
if [[ "\$(id -u)" -eq 0 ]]; then
  exec runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    SHELL="/bin/bash" \
    TERM="xterm-256color" \
    PATH="${PROFILE_BIN_DIR}:${WORKSPACE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    HTTP_PROXY="${PROXY_HTTP_URL}" \
    HTTPS_PROXY="${PROXY_HTTP_URL}" \
    ALL_PROXY="${PROXY_SOCKS_URL}" \
    NO_PROXY="127.0.0.1,localhost" \
    bash -c 'cd /workspace/projects && exec claude "\$@"' -- "\$@"
fi
cd /workspace/projects
exec env -i \
  HOME="${WORKSPACE_HOME}" \
  USER="${WORKSPACE_USER}" \
  LOGNAME="${WORKSPACE_USER}" \
  SHELL="/bin/bash" \
  TERM="xterm-256color" \
  PATH="${PROFILE_BIN_DIR}:${WORKSPACE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin" \
  TZ="${TZ_IANA}" \
  LANG="${POSIX_LOCALE}" \
  LC_ALL="${POSIX_LOCALE}" \
  HTTP_PROXY="${PROXY_HTTP_URL}" \
  HTTPS_PROXY="${PROXY_HTTP_URL}" \
  ALL_PROXY="${PROXY_SOCKS_URL}" \
  NO_PROXY="127.0.0.1,localhost" \
  claude "\$@"
WRAPPER_EOF
chown root:root "${CODE_WRAPPER_PATH}"
chmod 0755 "${CODE_WRAPPER_PATH}"

# Write proxy-enforced Chromium helper for OAuth login links opened by Claude Desktop
OAUTH_BROWSER_PATH="${PROFILE_BIN_DIR}/claude-oauth-browser"
cat > "${OAUTH_BROWSER_PATH}" <<BROWSER_EOF
#!/usr/bin/env bash
set -euo pipefail
export XDG_CURRENT_DESKTOP="XFCE"
export DESKTOP_SESSION="xfce"
export XDG_SESSION_TYPE="x11"
export GTK_IM_MODULE="fcitx"
export QT_IM_MODULE="fcitx"
export XMODIFIERS="@im=fcitx"
export SDL_IM_MODULE="fcitx"
exec /usr/bin/chromium \
  --no-sandbox \
  --disable-gpu \
  --disable-dev-shm-usage \
  --force-device-scale-factor="${SCREEN_SCALE}" \
  --proxy-server="${PROXY_HTTP_URL}" \
  --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" \
  --lang="${BROWSER_LANG}" \
  --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
  --enforce-webrtc-ip-permission-check \
  "\$@"
BROWSER_EOF
chown root:root "${OAUTH_BROWSER_PATH}"
chmod 0755 "${OAUTH_BROWSER_PATH}"

WS_XAUTH="${WS_AUTH_DIR}/workspace.Xauthority"
BR_XAUTH="${BR_AUTH_DIR}/browser.Xauthority"
WS_COOKIE="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
BR_COOKIE="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"

rm -f "${WS_XAUTH}" "${BR_XAUTH}" "${WS_XAUTH}-c" "${WS_XAUTH}-l" "${BR_XAUTH}-c" "${BR_XAUTH}-l"
install -m 0600 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" /dev/null "${WS_XAUTH}"
install -m 0600 -o "${BROWSER_USER}" -g "${BROWSER_USER}" /dev/null "${BR_XAUTH}"

if command -v xauth >/dev/null 2>&1; then
  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    xauth -q -f "${WS_XAUTH}" add "${VNC_DISPLAY}" . "${WS_COOKIE}" >/dev/null 2>&1 || true

  runuser -u "${BROWSER_USER}" -- env -i \
    HOME="${BROWSER_HOME}" \
    USER="${BROWSER_USER}" \
    LOGNAME="${BROWSER_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    xauth -q -f "${BR_XAUTH}" add "${BROWSER_VNC_DISPLAY}" . "${BR_COOKIE}" >/dev/null 2>&1 || true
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

# Start authenticated isolated Xvnc displays per user (VncAuth with distinct 0600 password files)
XVNC_STARTED=0
if command -v Xvnc >/dev/null 2>&1; then
  if ! command -v vncpasswd >/dev/null 2>&1; then
    echo "Error: vncpasswd is required to enforce VncAuth on Xvnc displays; refusing unauthenticated VNC." >&2
    exit 1
  fi

  WS_VNC_PASS="${WS_AUTH_DIR}/workspace.vncpasswd"
  BR_VNC_PASS="${BR_AUTH_DIR}/browser.vncpasswd"
  # Generate 48-bit base64url VncAuth secrets without head/SIGPIPE under pipefail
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
  BR_VNC_SECRET="$(generate_vnc_secret)"

  WS_VNC_SECRET_FILE="${PROFILE_AUTH_DIR}/workspace.vncsecret"
  rm -f "${WS_VNC_PASS}" "${BR_VNC_PASS}" "${WS_VNC_SECRET_FILE}"
  install -m 0600 -o root -g root /dev/null "${WS_VNC_SECRET_FILE}"
  printf '%s\n' "${WS_VNC_SECRET}" > "${WS_VNC_SECRET_FILE}"
  chmod 0600 "${WS_VNC_SECRET_FILE}"
  install -m 0600 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" /dev/null "${WS_VNC_PASS}"
  install -m 0600 -o "${BROWSER_USER}" -g "${BROWSER_USER}" /dev/null "${BR_VNC_PASS}"
  printf '%s\n' "${WS_VNC_SECRET}" | vncpasswd -f > "${WS_VNC_PASS}"
  printf '%s\n' "${BR_VNC_SECRET}" | vncpasswd -f > "${BR_VNC_PASS}"
  chown "${WORKSPACE_USER}:${WORKSPACE_USER}" "${WS_VNC_PASS}"
  chmod 0600 "${WS_VNC_PASS}"
  chown "${BROWSER_USER}:${BROWSER_USER}" "${BR_VNC_PASS}"
  chmod 0600 "${BR_VNC_PASS}"

  XVNC_DPI="$((96 * SCREEN_SCALE))"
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
      -auth "${WS_XAUTH}" \
      -geometry "${SCREEN_WIDTH}x${SCREEN_HEIGHT}" \
      -depth 24 \
      -dpi "${XVNC_DPI}" \
      -AlwaysShared \
      -SendPrimary=0 \
      -SetPrimary=0 \
      -interface "${GUEST_IP}" \
      -SecurityTypes VncAuth \
      -rfbauth "${WS_VNC_PASS}" \
      -rfbport "${VNC_PORT}" > "${RUN_LOG_DIR}/xvnc-ws.log" 2>&1 &

  runuser -u "${BROWSER_USER}" -- env -i \
    HOME="${BROWSER_HOME}" \
    USER="${BROWSER_USER}" \
    LOGNAME="${BROWSER_USER}" \
    XAUTHORITY="${BR_XAUTH}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    Xvnc "${BROWSER_VNC_DISPLAY}" \
      -auth "${BR_XAUTH}" \
      -geometry "${SCREEN_WIDTH}x${SCREEN_HEIGHT}" \
      -depth 24 \
      -dpi "${XVNC_DPI}" \
      -AlwaysShared \
      -SendPrimary=0 \
      -SetPrimary=0 \
      -interface "${GUEST_IP}" \
      -SecurityTypes VncAuth \
      -rfbauth "${BR_VNC_PASS}" \
      -rfbport "${BROWSER_VNC_PORT}" > "${RUN_LOG_DIR}/xvnc-br.log" 2>&1 &

  XVNC_STARTED=1
fi

# Start PulseAudio with synthetic USB audio sink description for workspaceUser without shell eval
if command -v pulseaudio >/dev/null 2>&1 && command -v pactl >/dev/null 2>&1; then
  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    pulseaudio --daemonize=yes --exit-idle-time=-1 >/dev/null 2>&1 || true

  runuser -u "${WORKSPACE_USER}" -- env -i \
    HOME="${WORKSPACE_HOME}" \
    USER="${WORKSPACE_USER}" \
    LOGNAME="${WORKSPACE_USER}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    pactl load-module module-null-sink \
      "sink_name=${AUDIO_SINK_NAME}" \
      "sink_properties=device.description=\"${AUDIO_SINK_DESC// /_}\" device.bus=\"usb\"" >/dev/null 2>&1 || true
fi

# Read Chromium anti-leak flags from chromium-flags.json via jq or python3
CHROMIUM_ARGS=()
if command -v jq >/dev/null 2>&1; then
  while IFS= read -r -d '' flag_arg; do
    CHROMIUM_ARGS+=("${flag_arg}")
  done < <(jq -j '.args[] | ., "\u0000"' "${CHROMIUM_FLAGS_PATH}")
elif command -v python3 >/dev/null 2>&1; then
  while IFS= read -r -d '' flag_arg; do
    CHROMIUM_ARGS+=("${flag_arg}")
  done < <(python3 -c 'import json, sys; data = json.load(open(sys.argv[1], "r", encoding="utf-8")); sys.stdout.write("".join(str(x) + "\0" for x in data.get("args", [])))' "${CHROMIUM_FLAGS_PATH}")
else
  echo "Error: neither jq nor python3 installed to read '${CHROMIUM_FLAGS_PATH}'" >&2
  exit 1
fi

if [[ "${#CHROMIUM_ARGS[@]}" -eq 0 ]]; then
  echo "Error: empty Chromium argument list in '${CHROMIUM_FLAGS_PATH}'" >&2
  exit 1
fi

# Launch Chromium under isolated browserUser after browser X11 socket is ready
if command -v chromium >/dev/null 2>&1; then
  if [[ "${XVNC_STARTED}" -eq 1 ]]; then
    wait_for_x11_socket "${BROWSER_VNC_DISPLAY}" || true
  fi
  runuser -u "${BROWSER_USER}" -- env -i \
    HOME="${BROWSER_HOME}" \
    USER="${BROWSER_USER}" \
    LOGNAME="${BROWSER_USER}" \
    DISPLAY="${BROWSER_VNC_DISPLAY}" \
    XAUTHORITY="${BR_XAUTH}" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    TZ="${TZ_IANA}" \
    LANG="${POSIX_LOCALE}" \
    LC_ALL="${POSIX_LOCALE}" \
    HTTP_PROXY="${PROXY_HTTP_URL}" \
    HTTPS_PROXY="${PROXY_HTTP_URL}" \
    ALL_PROXY="${PROXY_SOCKS_URL}" \
    NO_PROXY="127.0.0.1,localhost" \
    chromium "${CHROMIUM_ARGS[@]}" >/dev/null 2>&1 &
fi

# Launch lightweight Openbox WM + D-Bus + official Claude Desktop under isolated workspaceUser
if [[ "${XVNC_STARTED}" -eq 1 ]]; then
  wait_for_x11_socket "${VNC_DISPLAY}" || true
  : > "${PROFILE_AUTH_DIR}/vnc.ready"
  chmod 0600 "${PROFILE_AUTH_DIR}/vnc.ready"

  # Ensure workspaceUser has a minimal Openbox config that auto-maximizes Claude Desktop cleanly
  OB_CONF_DIR="${WORKSPACE_HOME}/.config/openbox"
  OB_RC_FILE="${OB_CONF_DIR}/rc.xml"
  if [[ ! -f "${OB_RC_FILE}" ]]; then
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      mkdir -p "${OB_CONF_DIR}"
    runuser -u "${WORKSPACE_USER}" -- env -i HOME="${WORKSPACE_HOME}" PATH="/usr/bin:/bin" \
      bash -c 'cat > "$1"' -- "${OB_RC_FILE}" <<'OB_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <applications>
    <application class="com.anthropic.Claude">
      <maximized>true</maximized>
      <decor>yes</decor>
    </application>
    <application class="Claude">
      <maximized>true</maximized>
      <decor>yes</decor>
    </application>
  </applications>
</openbox_config>
OB_EOF
  fi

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
      PATH="${PROFILE_BIN_DIR}:/usr/local/bin:/usr/bin:/bin" \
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
  DESKTOP_LAUNCHER_PATH="${PROFILE_BIN_DIR}/claude-desktop-session"
  cat > "${DESKTOP_LAUNCHER_PATH}" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -euo pipefail
mkdir -p "${XDG_RUNTIME_DIR}"
chmod 0700 "${XDG_RUNTIME_DIR}"
if command -v gnome-keyring-daemon >/dev/null 2>&1; then
  KR_DIR="${HOME}/.local/share/keyrings"
  KR_KEY_FILE="${KR_DIR}/.claudedeck-unlock"
  mkdir -p "${KR_DIR}"
  chmod 0700 "${KR_DIR}"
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
exec claude-desktop --no-sandbox --disable-gpu --disable-dev-shm-usage --force-device-scale-factor="${SCREEN_SCALE}"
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
      BROWSER="${OAUTH_BROWSER_PATH}" \
      XDG_CURRENT_DESKTOP="XFCE" \
      DESKTOP_SESSION="xfce" \
      XDG_SESSION_TYPE="x11" \
      GDK_SCALE="${SCREEN_SCALE}" \
      SCREEN_SCALE="${SCREEN_SCALE}" \
      GTK_IM_MODULE="fcitx" \
      QT_IM_MODULE="fcitx" \
      XMODIFIERS="@im=fcitx" \
      SDL_IM_MODULE="fcitx" \
      GLFW_IM_MODULE="ibus" \
      XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}" \
      PATH="${PROFILE_BIN_DIR}:${WORKSPACE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin" \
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
      > "${RUN_LOG_DIR}/claude-desktop.log" 2>&1 &
  else
    runuser -u "${WORKSPACE_USER}" -- env -i \
      HOME="${WORKSPACE_HOME}" \
      USER="${WORKSPACE_USER}" \
      LOGNAME="${WORKSPACE_USER}" \
      DISPLAY="${VNC_DISPLAY}" \
      XAUTHORITY="${WS_XAUTH}" \
      BROWSER="${OAUTH_BROWSER_PATH}" \
      XDG_CURRENT_DESKTOP="XFCE" \
      DESKTOP_SESSION="xfce" \
      XDG_SESSION_TYPE="x11" \
      GDK_SCALE="${SCREEN_SCALE}" \
      SCREEN_SCALE="${SCREEN_SCALE}" \
      GTK_IM_MODULE="fcitx" \
      QT_IM_MODULE="fcitx" \
      XMODIFIERS="@im=fcitx" \
      SDL_IM_MODULE="fcitx" \
      XDG_RUNTIME_DIR="/tmp/xdg-${WORKSPACE_USER}" \
      PATH="${PROFILE_BIN_DIR}:${WORKSPACE_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin" \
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
      > "${RUN_LOG_DIR}/claude-desktop.log" 2>&1 &
  fi
fi

# Keep PID 1 of the profile namespace alive until stopped
exec sleep infinity
INNER_EOF

chmod 0700 "${INNER_SCRIPT}"

rm -f "${PROFILE_AUTH_DIR}/vnc.ready" "${PROFILE_AUTH_DIR}/workspace.vncsecret"

nohup ip netns exec "${NETNS_NAME}" \
  env -i \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    PROFILE_ID="${PROFILE_ID}" \
    PROFILE_STATE_DIR="${PROFILE_STATE_DIR}" \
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
    VNC_DISPLAY="${VNC_DISPLAY}" \
    VNC_PORT="${VNC_PORT}" \
    BROWSER_VNC_DISPLAY="${BROWSER_VNC_DISPLAY}" \
    BROWSER_VNC_PORT="${BROWSER_VNC_PORT}" \
    CHROMIUM_FLAGS_PATH="${CHROMIUM_FLAGS_PATH}" \
  unshare --uts --mount --pid --fork --mount-proc --kill-child=SIGKILL "${INNER_SCRIPT}" \
  > "${RUN_LOG_DIR}/namespace.log" 2>&1 &

NS_BG_PID=$!
echo "${NS_BG_PID}" > "${RUNTIME_PID_DIR}/namespace.pid"
echo "${NS_BG_PID}" > "${PROFILE_STATE_DIR}/namespace.pid"

# Wait for Xvnc + VncAuth secret inside the isolated namespace before opening loopback VNC forwarder
if command -v Xvnc >/dev/null 2>&1; then
  vnc_wait_attempts=100
  while (( vnc_wait_attempts > 0 )); do
    if [[ -f "${PROFILE_AUTH_DIR}/vnc.ready" && -s "${PROFILE_AUTH_DIR}/workspace.vncsecret" ]]; then
      break
    fi
    sleep 0.1
    vnc_wait_attempts=$((vnc_wait_attempts - 1))
  done
  if [[ ! -s "${PROFILE_AUTH_DIR}/workspace.vncsecret" ]]; then
    echo "Error: isolated Xvnc did not become ready within 10s (see ${RUN_LOG_DIR}/namespace.log)" >&2
    exit 1
  fi
  if command -v socat >/dev/null 2>&1; then
    nohup socat \
      "TCP-LISTEN:${VNC_PORT},bind=127.0.0.1,reuseaddr,fork" \
      "TCP:${GUEST_IP}:${VNC_PORT}" \
      > "${RUN_LOG_DIR}/socat-vnc.log" 2>&1 &
    SOCAT_VNC_PID=$!
    echo "${SOCAT_VNC_PID}" > "${RUNTIME_PID_DIR}/socat-vnc.pid"
    echo "${SOCAT_VNC_PID}" > "${PROFILE_STATE_DIR}/socat-vnc.pid"
  fi
fi

echo "Profile ${PROFILE_ID} namespace ${NETNS_NAME} started (PID $(cat "${PROFILE_STATE_DIR}/namespace.pid"))."

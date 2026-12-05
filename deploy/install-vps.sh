#!/usr/bin/env bash
# ClaudeDeck Remote VPS One-Command Setup Script
#
# Generates a 256-bit Bearer token file at /opt/claudedeck/data/tunnel.token (root:10001 0640
# when run as root; 0600 when run non-root), creates a persistent ECDSA P-256 self-signed TLS
# certificate with Subject Alternative Names (SAN) for the VPS public IP/domain + loopback,
# starts the hardened Docker Compose stack, and prints the Endpoint URL, Pinned SHA-256
# fingerprint, and Token file path.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
DATA_DIR="/opt/claudedeck/data"
ENV_FILE="/opt/claudedeck/.env"
PUBLIC_HOST=""
PORT="8787"
CERT_DAYS="365"
CONTAINER_GID="10001"
ROTATE_TOKEN=0
ROTATE_CERT=0
NO_START=0
TEMP_OPENSSL_CNF=""

cleanup_temp_files() {
  if [[ -n "${TEMP_OPENSSL_CNF:-}" && -f "${TEMP_OPENSSL_CNF}" ]]; then
    rm -f -- "${TEMP_OPENSSL_CNF}"
  fi
}
trap cleanup_temp_files EXIT

usage() {
  cat <<'EOF'
Usage: install-vps.sh [options]

Options:
  --public-host <ip-or-dns>  Public IP address or domain name for TLS SAN & wss:// URL
  --data-dir <path>          Persistent secret/TLS directory (default: /opt/claudedeck/data)
  --port <port>              Published TLS tunnel port (default: 8787)
  --days <days>              Self-signed TLS certificate validity in days (default: 365)
  --rotate-token             Regenerate tunnel.token even if it already exists
  --rotate-cert              Regenerate server.cert.pem / server.key.pem even if they exist
  --no-start                 Generate secrets, TLS certs, and .env without starting Compose
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-host)
      if [[ $# -lt 2 ]]; then
        echo "Error: --public-host requires a value" >&2
        exit 2
      fi
      PUBLIC_HOST="$2"
      shift 2
      ;;
    --data-dir)
      if [[ $# -lt 2 ]]; then
        echo "Error: --data-dir requires a path" >&2
        exit 2
      fi
      DATA_DIR="$2"
      shift 2
      ;;
    --port)
      if [[ $# -lt 2 ]]; then
        echo "Error: --port requires a port number" >&2
        exit 2
      fi
      PORT="$2"
      shift 2
      ;;
    --days)
      if [[ $# -lt 2 ]]; then
        echo "Error: --days requires a positive integer" >&2
        exit 2
      fi
      CERT_DAYS="$2"
      shift 2
      ;;
    --rotate-token)
      ROTATE_TOKEN=1
      shift
      ;;
    --rotate-cert)
      ROTATE_CERT=1
      shift
      ;;
    --no-start)
      NO_START=1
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

if [[ ! "${PORT}" =~ ^[0-9]{1,5}$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "Error: invalid --port '${PORT}' (must be 1..65535)" >&2
  exit 2
fi

if [[ ! "${CERT_DAYS}" =~ ^[0-9]+$ ]] || (( CERT_DAYS < 1 || CERT_DAYS > 3650 )); then
  echo "Error: invalid --days '${CERT_DAYS}' (must be 1..3650)" >&2
  exit 2
fi

DATA_DIR="${DATA_DIR%/}"
if [[ -z "${DATA_DIR}" || ! "${DATA_DIR}" =~ ^/[A-Za-z0-9._/-]+$ || "${DATA_DIR}" == *".."* ]]; then
  echo "Error: invalid --data-dir '${DATA_DIR}' (must match ^/[A-Za-z0-9._/-]+$ without '..')" >&2
  exit 2
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: openssl is required to generate 256-bit tokens and TLS certificates." >&2
  exit 1
fi

if [[ "${NO_START}" -eq 0 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Error: install-vps.sh must run as root (e.g. via sudo) unless --no-start is set, so '${DATA_DIR}' secrets can be chowned to root:${CONTAINER_GID} (0640) for container UID ${CONTAINER_GID}." >&2
    exit 1
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker is required to start the ClaudeDeck VPS stack." >&2
    exit 1
  fi
  if ! docker compose version >/dev/null 2>&1; then
    echo "Error: docker compose plugin v2 is required." >&2
    exit 1
  fi
  if [[ ! -f "${COMPOSE_FILE}" ]]; then
    echo "Error: compose file not found at '${COMPOSE_FILE}'." >&2
    exit 1
  fi
fi

detect_public_host() {
  local detected=""
  if command -v curl >/dev/null 2>&1; then
    detected="$(curl --proto '=https' --tlsv1.2 -fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)"
  fi
  if [[ -z "${detected}" ]] && command -v hostname >/dev/null 2>&1; then
    detected="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [[ -z "${detected}" ]]; then
    detected="127.0.0.1"
  fi
  printf '%s' "${detected}"
}

is_valid_ipv4() {
  local candidate="$1"
  if [[ ! "${candidate}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    return 1
  fi
  local o1="${BASH_REMATCH[1]}"
  local o2="${BASH_REMATCH[2]}"
  local o3="${BASH_REMATCH[3]}"
  local o4="${BASH_REMATCH[4]}"
  (( 10#${o1} <= 255 && 10#${o2} <= 255 && 10#${o3} <= 255 && 10#${o4} <= 255 ))
}

is_valid_ipv6() {
  local candidate="$1"
  if [[ ! "${candidate}" =~ ^[0-9A-Fa-f:]+$ ]]; then
    return 1
  fi
  if [[ "${candidate}" != *:*:* || "${candidate}" == *:::* ]]; then
    return 1
  fi
  if [[ "${candidate}" == :[^:]* || "${candidate}" == *[^:]: ]]; then
    return 1
  fi
  local without_double="${candidate//::/}"
  local double_count=$(( (${#candidate} - ${#without_double}) / 2 ))
  if (( double_count > 1 )); then
    return 1
  fi
  local IFS=':'
  local -a groups=()
  read -r -a groups <<< "${candidate}"
  local non_empty=0
  local grp
  for grp in "${groups[@]}"; do
    if [[ -z "${grp}" ]]; then
      continue
    fi
    if [[ ! "${grp}" =~ ^[0-9A-Fa-f]{1,4}$ ]]; then
      return 1
    fi
    non_empty=$((non_empty + 1))
  done
  if (( double_count == 0 )); then
    (( non_empty == 8 ))
  else
    (( non_empty <= 7 ))
  fi
}

is_valid_dns_hostname() {
  local candidate="$1"
  if [[ -z "${candidate}" || "${#candidate}" -gt 253 ]]; then
    return 1
  fi
  if [[ "${candidate}" == *:* || "${candidate}" == .* || "${candidate}" == *. || "${candidate}" == *..* ]]; then
    return 1
  fi
  # Pure numeric dotted values must pass IPv4 validation rather than DNS fallback
  if [[ "${candidate}" =~ ^[0-9.]+$ ]]; then
    return 1
  fi
  local IFS='.'
  local -a labels=()
  read -r -a labels <<< "${candidate}"
  local label
  for label in "${labels[@]}"; do
    if [[ ! "${label}" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]; then
      return 1
    fi
  done
  return 0
}

if [[ -z "${PUBLIC_HOST}" ]]; then
  PUBLIC_HOST="$(detect_public_host)"
fi

PUBLIC_HOST_IS_IP=0
if is_valid_ipv4 "${PUBLIC_HOST}" || is_valid_ipv6 "${PUBLIC_HOST}"; then
  PUBLIC_HOST_IS_IP=1
elif ! is_valid_dns_hostname "${PUBLIC_HOST}"; then
  echo "Error: invalid --public-host '${PUBLIC_HOST}' (must be a valid IPv4, IPv6, or RFC-1123 DNS hostname without port)" >&2
  exit 2
fi

PARENT_DIR="$(dirname -- "${DATA_DIR}")"
if [[ -z "${PARENT_DIR}" || "${PARENT_DIR}" == "/" ]]; then
  echo "Error: --data-dir '${DATA_DIR}' must not have '/' as its parent directory (refusing to write '/.env')." >&2
  exit 2
fi
ENV_FILE="${PARENT_DIR}/.env"

reject_if_symlink() {
  local target="$1"
  if [[ -L "${target}" ]]; then
    echo "Error: refusing to operate on symlink '${target}'." >&2
    exit 1
  fi
}

TOKEN_FILE="${DATA_DIR}/tunnel.token"
CERT_FILE="${DATA_DIR}/server.cert.pem"
KEY_FILE="${DATA_DIR}/server.key.pem"

reject_if_symlink "${PARENT_DIR}"
reject_if_symlink "${DATA_DIR}"
reject_if_symlink "${ENV_FILE}"
reject_if_symlink "${TOKEN_FILE}"
reject_if_symlink "${CERT_FILE}"
reject_if_symlink "${KEY_FILE}"

umask 077
mkdir -p "${DATA_DIR}"
reject_if_symlink "${DATA_DIR}"
chmod 0700 "${DATA_DIR}"

if [[ "${ROTATE_TOKEN}" -eq 1 || ! -f "${TOKEN_FILE}" ]]; then
  echo "[claudedeck-vps] Generating 256-bit Bearer token at ${TOKEN_FILE}..."
  reject_if_symlink "${TOKEN_FILE}"
  openssl rand -hex 32 > "${TOKEN_FILE}"
  chmod 0600 "${TOKEN_FILE}"
else
  echo "[claudedeck-vps] Preserving existing Bearer token at ${TOKEN_FILE}."
  reject_if_symlink "${TOKEN_FILE}"
  chmod 0600 "${TOKEN_FILE}"
fi

generate_persistent_tls_cert() {
  TEMP_OPENSSL_CNF="$(mktemp)"
  local cnf_file="${TEMP_OPENSSL_CNF}"

  local is_ip="${PUBLIC_HOST_IS_IP}"

  {
    echo "[req]"
    echo "distinguished_name = req_distinguished_name"
    echo "x509_extensions = v3_server"
    echo "prompt = no"
    echo ""
    echo "[req_distinguished_name]"
    echo "CN = ${PUBLIC_HOST}"
    echo ""
    echo "[v3_server]"
    echo "basicConstraints = critical,CA:FALSE"
    echo "keyUsage = critical,digitalSignature,keyEncipherment"
    echo "extendedKeyUsage = serverAuth"
    echo "subjectAltName = @alt_names"
    echo ""
    echo "[alt_names]"
    echo "DNS.1 = localhost"
    echo "IP.1 = 127.0.0.1"
    if [[ "${is_ip}" -eq 1 ]]; then
      if [[ "${PUBLIC_HOST}" != "127.0.0.1" ]]; then
        echo "IP.2 = ${PUBLIC_HOST}"
      fi
    else
      if [[ "${PUBLIC_HOST}" != "localhost" ]]; then
        echo "DNS.2 = ${PUBLIC_HOST}"
      fi
    fi
  } > "${cnf_file}"

  echo "[claudedeck-vps] Generating persistent ECDSA P-256 TLS certificate (SAN: ${PUBLIC_HOST})..."
  local openssl_err=""
  if ! openssl_err="$(
    openssl req -x509 \
      -newkey ec \
      -pkeyopt ec_paramgen_curve:prime256v1 \
      -nodes \
      -days "${CERT_DAYS}" \
      -keyout "${KEY_FILE}" \
      -out "${CERT_FILE}" \
      -config "${cnf_file}" \
      -extensions v3_server 2>&1 >/dev/null
  )"; then
    echo "Error: openssl failed to generate persistent TLS certificate:" >&2
    printf '%s\n' "${openssl_err}" >&2
    rm -f -- "${cnf_file}"
    TEMP_OPENSSL_CNF=""
    exit 1
  fi

  rm -f -- "${cnf_file}"
  TEMP_OPENSSL_CNF=""

  chmod 0600 "${KEY_FILE}"
  chmod 0644 "${CERT_FILE}"
}

if [[ "${ROTATE_CERT}" -eq 1 || ! -f "${CERT_FILE}" || ! -f "${KEY_FILE}" ]]; then
  generate_persistent_tls_cert
else
  echo "[claudedeck-vps] Preserving existing TLS certificate at ${CERT_FILE}."
  chmod 0600 "${KEY_FILE}"
  chmod 0644 "${CERT_FILE}"
fi

# Ensure root owns the secret/cert directory & files while non-root container GID 10001 has read-only access
reject_if_symlink "${DATA_DIR}"
reject_if_symlink "${TOKEN_FILE}"
reject_if_symlink "${KEY_FILE}"
reject_if_symlink "${CERT_FILE}"
reject_if_symlink "${ENV_FILE}"

if [[ "$(id -u)" -eq 0 ]]; then
  chown -h "0:${CONTAINER_GID}" "${DATA_DIR}" "${TOKEN_FILE}" "${KEY_FILE}" "${CERT_FILE}"
  chmod 0750 "${DATA_DIR}"
  chmod 0640 "${TOKEN_FILE}" "${KEY_FILE}" "${CERT_FILE}"
fi

PINNED_SHA256="$(openssl x509 -in "${CERT_FILE}" -noout -fingerprint -sha256 | sed 's/^.*=//')"

cat > "${ENV_FILE}" <<EOF
CLAUDEDECK_DATA_DIR=${DATA_DIR}
CLAUDEDECK_PUBLIC_HOST=${PUBLIC_HOST}
CLAUDEDECK_PORT=${PORT}
CLAUDEDECK_PUBLIC_PORT=${PORT}
EOF
chmod 0600 "${ENV_FILE}"

if [[ "${NO_START}" -eq 0 ]]; then
  echo "[claudedeck-vps] Starting ClaudeDeck Remote Server via Docker Compose..."
  docker compose -f "${COMPOSE_FILE}" --env-file "${ENV_FILE}" up -d --build
fi

ADVERTISED_HOST="${PUBLIC_HOST}"
if [[ "${ADVERTISED_HOST}" == *:* ]]; then
  ADVERTISED_HOST="[${ADVERTISED_HOST}]"
fi
ENDPOINT_URL="wss://${ADVERTISED_HOST}:${PORT}/tunnel"

cat <<EOF
========================================================================
 ClaudeDeck Remote VPS Stack Configured
========================================================================
 Endpoint URL   : ${ENDPOINT_URL}
 Pinned SHA-256 : ${PINNED_SHA256}
 Token File     : ${TOKEN_FILE}
 TLS Cert File  : ${CERT_FILE}
========================================================================
 Read token securely:  sudo cat ${TOKEN_FILE}
 Verify health probe:  curl -kfsS https://127.0.0.1:${PORT}/healthz
========================================================================
EOF

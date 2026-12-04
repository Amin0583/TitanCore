#!/usr/bin/env bash
set -euo pipefail

# TitanCore Standalone One-Line Installer (Ubuntu / Debian)
# Usage: bash <(curl -Ls https://raw.githubusercontent.com/Amin0583/TitanCore/main/install.sh)

REPO_SLUG="Amin0583/TitanCore"
REPO_URL="https://github.com/${REPO_SLUG}.git"
RELEASE_DL_BASE="https://github.com/${REPO_SLUG}/releases/latest/download"
INSTALL_DIR="/opt/titancore"
ETC_DIR="/etc/titancore"
ENV_FILE="${ETC_DIR}/titancore.env"
CREDS_FILE="${ETC_DIR}/admin.credentials"
BRANCH="${TITANCORE_BRANCH:-main}"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[TitanCore]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[TitanCore]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[TitanCore]${NC} $*"; }
log_error() { echo -e "${RED}[TitanCore ERROR]${NC} $*" >&2; }

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    log_error "Please run as root (e.g. sudo bash install.sh)."
    exit 1
  fi
}

check_os() {
  if [[ ! -f /etc/os-release ]]; then
    log_error "Cannot detect OS (/etc/os-release missing). Supported OS: Ubuntu / Debian."
    exit 1
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  local id_lower="${ID:-}"
  local like_lower="${ID_LIKE:-}"
  if [[ "$id_lower" != "ubuntu" && "$id_lower" != "debian" && "$like_lower" != *"debian"* && "$like_lower" != *"ubuntu"* ]]; then
    log_error "Unsupported OS (${PRETTY_NAME:-$id_lower}). TitanCore supports Ubuntu and Debian."
    exit 1
  fi
  if ! command -v apt-get >/dev/null 2>&1; then
    log_error "apt-get is required on Ubuntu/Debian."
    exit 1
  fi
  log_ok "Detected OS: ${PRETTY_NAME:-$id_lower}"
}

detect_arch() {
  local raw_arch
  raw_arch="$(uname -m)"
  case "$raw_arch" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      log_error "Unsupported CPU architecture: ${raw_arch}. Supported: amd64, arm64."
      exit 1
      ;;
  esac
}

detect_public_ip() {
  local ip=""
  ip="$(curl -fsSL -4 --max-time 4 https://api.ipify.org 2>/dev/null || true)"
  if [[ -z "$ip" ]]; then
    ip="$(curl -fsSL -4 --max-time 4 https://ifconfig.me 2>/dev/null || true)"
  fi
  if [[ -z "$ip" ]]; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [[ -z "$ip" ]]; then
    ip="127.0.0.1"
  fi
  echo "$ip"
}

install_dependencies() {
  log_info "Checking & installing system prerequisites..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl git ca-certificates gnupg openssl jq iproute2 iptables wireguard-tools openvpn

  if ! command -v docker >/dev/null 2>&1; then
    log_info "Docker not found. Installing Docker Engine..."
    curl -fsSL https://get.docker.com | sh
  fi

  if command -v systemctl >/dev/null 2>&1; then
    systemctl enable --now docker >/dev/null 2>&1 || true
  fi

  if ! docker compose version >/dev/null 2>&1; then
    log_info "Installing docker compose plugin..."
    apt-get update -qq
    apt-get install -y -qq docker-compose-plugin || {
      local arch
      arch="$(uname -m)"
      mkdir -p /usr/local/lib/docker/cli-plugins
      curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-${arch}" \
        -o /usr/local/lib/docker/cli-plugins/docker-compose
      chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
    }
  fi

  log_ok "Prerequisites ready (Docker $(docker --version | awk '{print $3}' | tr -d ','), $(docker compose version))."
}

clone_or_update_repo() {
  log_info "Syncing TitanCore repository (${REPO_URL}) -> ${INSTALL_DIR}..."
  if [[ -d "${INSTALL_DIR}/.git" ]]; then
    git -C "$INSTALL_DIR" remote set-url origin "$REPO_URL"
    git -C "$INSTALL_DIR" fetch --all --tags --prune
    git -C "$INSTALL_DIR" checkout -f "$BRANCH" 2>/dev/null || git -C "$INSTALL_DIR" checkout -b "$BRANCH" "origin/${BRANCH}"
    git -C "$INSTALL_DIR" reset --hard "origin/${BRANCH}"
  else
    if [[ -d "$INSTALL_DIR" ]] && [[ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null || true)" ]]; then
      mv "$INSTALL_DIR" "${INSTALL_DIR}.bak.$(date +%Y%m%d%H%M%S)"
    fi
    git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
  fi
  chmod +x "${INSTALL_DIR}/install.sh" "${INSTALL_DIR}/deploy/install.sh" 2>/dev/null || true
}

generate_secrets_and_env() {
  mkdir -p "$ETC_DIR"
  chmod 700 "$ETC_DIR"

  if [[ ! -f "$ENV_FILE" ]]; then
    log_info "Generating strong random encryption keys & Super Admin credentials..."
    local pg_pass master_key jwt_sec portal_sec panel_path init_user init_pass public_ip
    pg_pass="$(openssl rand -hex 16)"
    master_key="$(openssl rand -hex 32)"
    jwt_sec="$(openssl rand -hex 32)"
    portal_sec="$(openssl rand -hex 32)"
    panel_path="/titan-$(openssl rand -hex 4)"
    init_user="admin_$(openssl rand -hex 3)"
    init_pass="Tc!$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)"
    public_ip="$(detect_public_ip)"

    printf '%s\n' "$master_key" > "${ETC_DIR}/master.key"
    chmod 600 "${ETC_DIR}/master.key"

    cat > "$ENV_FILE" <<EOF
POSTGRES_DB=titancore
POSTGRES_USER=titancore
POSTGRES_PASSWORD=${pg_pass}
TITANCORE_MASTER_KEY=${master_key}
TITANCORE_JWT_SECRET=${jwt_sec}
TITANCORE_PORTAL_SECRET=${portal_sec}
TITANCORE_PANEL_PATH=${panel_path}
TITANCORE_PUBLIC_URL=http://${public_ip}
TITANCORE_WEBAUTHN_RPID=${public_ip}
TITANCORE_WEBAUTHN_ORIGINS=http://${public_ip}
TITANCORE_INIT_USER=${init_user}
TITANCORE_INIT_PASS=${init_pass}
TITANCORE_HOST_IP=${public_ip}
EOF
    chmod 600 "$ENV_FILE"

    cat > "$CREDS_FILE" <<EOF
PANEL_URL=http://${public_ip}${panel_path}
SECRET_PATH=${panel_path}
USERNAME=${init_user}
PASSWORD=${init_pass}
EOF
    chmod 600 "$CREDS_FILE"
  else
    log_info "Preserving existing secrets at ${ENV_FILE}."
  fi

  ln -sf "$ENV_FILE" "${INSTALL_DIR}/deploy/.env"
}

install_cli_and_agent_binaries() {
  local arch
  arch="$(detect_arch)"
  mkdir -p /usr/local/bin

  log_info "Checking GitHub Releases for prebuilt Linux ${arch} binaries..."
  local dl_ok=true
  if curl -fsSL "${RELEASE_DL_BASE}/titancore-linux-${arch}" -o /usr/local/bin/titancore.tmp \
    && curl -fsSL "${RELEASE_DL_BASE}/titancore-agent-linux-${arch}" -o /usr/local/bin/titancore-agent.tmp; then
    mv /usr/local/bin/titancore.tmp /usr/local/bin/titancore
    mv /usr/local/bin/titancore-agent.tmp /usr/local/bin/titancore-agent
    chmod 755 /usr/local/bin/titancore /usr/local/bin/titancore-agent
    log_ok "Installed prebuilt titancore CLI & agent binaries from GitHub Releases."
  else
    rm -f /usr/local/bin/titancore.tmp /usr/local/bin/titancore-agent.tmp
    dl_ok=false
  fi

  if [[ "$dl_ok" == false ]]; then
    if [[ -f "${INSTALL_DIR}/go.mod" ]] && command -v go >/dev/null 2>&1; then
      log_info "Building titancore CLI & agent using local Go toolchain..."
      (cd "$INSTALL_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -ldflags="-s -w" -o /usr/local/bin/titancore ./cmd/cli)
      (cd "$INSTALL_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -ldflags="-s -w" -o /usr/local/bin/titancore-agent ./cmd/agent)
      chmod 755 /usr/local/bin/titancore /usr/local/bin/titancore-agent
    elif command -v docker >/dev/null 2>&1; then
      log_info "No prebuilt release found yet; building titancore CLI & agent via golang:1.23-alpine container..."
      docker run --rm -v "${INSTALL_DIR}:/src" -v "/usr/local/bin:/out" -w /src \
        -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH="$arch" \
        golang:1.23-alpine sh -c \
        'go build -ldflags="-s -w" -o /out/titancore ./cmd/cli && go build -ldflags="-s -w" -o /out/titancore-agent ./cmd/agent && chmod 755 /out/titancore /out/titancore-agent'
    else
      log_warn "Could not download or compile titancore CLI."
      return 1
    fi
    log_ok "Installed /usr/local/bin/titancore & /usr/local/bin/titancore-agent."
  fi
}

print_summary() {
  local panel_url="" secret_path="" username="" password=""
  if [[ -f "$CREDS_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CREDS_FILE"
    panel_url="${PANEL_URL:-}"
    secret_path="${SECRET_PATH:-}"
    username="${USERNAME:-}"
    password="${PASSWORD:-}"
  elif [[ -f "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    secret_path="${TITANCORE_PANEL_PATH:-/}"
    panel_url="${TITANCORE_PUBLIC_URL:-http://127.0.0.1}${secret_path}"
    username="${TITANCORE_INIT_USER:-admin}"
    password="${TITANCORE_INIT_PASS:-(set previously)}"
  fi

  echo ""
  echo -e "${GREEN}============================================================${NC}"
  echo -e "${GREEN}          TitanCore Installation Complete!                  ${NC}"
  echo -e "${GREEN}============================================================${NC}"
  echo -e "  ${CYAN}Panel URL:${NC}     ${panel_url}"
  echo -e "  ${CYAN}Secret Path:${NC}   ${secret_path}"
  echo -e "  ${CYAN}Username:${NC}      ${username}"
  echo -e "  ${CYAN}Password:${NC}      ${password}"
  echo -e "  ${CYAN}Credentials:${NC}   ${CREDS_FILE} (chmod 600)"
  echo -e "  ${CYAN}Config Env:${NC}    ${ENV_FILE} (chmod 600)"
  echo -e "${GREEN}------------------------------------------------------------${NC}"
  echo -e "  Manage anytime with the global ${CYAN}titancore${NC} CLI:"
  echo -e "    titancore status | logs | doctor | backup | update | restart"
  echo -e "${GREEN}============================================================${NC}"
  echo ""
}

install_master() {
  require_root
  check_os
  install_dependencies
  clone_or_update_repo
  generate_secrets_and_env
  install_cli_and_agent_binaries

  log_info "Starting TitanCore stack with Docker Compose..."
  docker compose --env-file "$ENV_FILE" -f "${INSTALL_DIR}/deploy/docker-compose.yml" up -d --build

  log_info "Waiting for titancore-api health check..."
  local i
  for i in $(seq 1 20); do
    if curl -fsSL http://127.0.0.1/healthz >/dev/null 2>&1 || curl -fsSL http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done

  print_summary
}

upgrade_zero_downtime() {
  require_root
  clone_or_update_repo
  install_cli_and_agent_binaries
  if [[ -f "${INSTALL_DIR}/deploy/docker-compose.yml" ]] && command -v docker >/dev/null 2>&1; then
    # RULES: Update control-plane containers ONLY; active VPN data plane remains connected.
    docker compose --env-file "$ENV_FILE" -f "${INSTALL_DIR}/deploy/docker-compose.yml" \
      up -d --no-deps --build titancore-api titancore-portal titancore-web
  fi
  log_ok "Zero-downtime control-plane upgrade complete (VPN tunnels untouched)."
}

show_menu() {
  echo ""
  echo "=== TitanCore Management Menu ==="
  echo "1) Install / Repair Master Control Plane"
  echo "2) Zero-Downtime Upgrade (Amin0583/TitanCore)"
  echo "3) System Status & Doctor"
  echo "4) Show Panel URL & Saved Credentials"
  echo "5) Create Backup Archive"
  echo "6) Uninstall Services"
  echo "0) Exit"
  read -r -p "Select option: " choice
  case "$choice" in
    1) install_master ;;
    2) upgrade_zero_downtime ;;
    3) /usr/local/bin/titancore status || true; /usr/local/bin/titancore doctor || true ;;
    4) print_summary ;;
    5) mkdir -p /var/backups; /usr/local/bin/titancore backup "/var/backups/titancore-$(date +%Y%m%d-%H%M%S).tar.gz" ;;
    6) /usr/local/bin/titancore uninstall ;;
    0) exit 0 ;;
    *) log_error "Invalid option"; exit 1 ;;
  esac
}

case "${1:-}" in
  --install)   install_master ;;
  --upgrade)   upgrade_zero_downtime ;;
  --uninstall) require_root; /usr/local/bin/titancore uninstall ;;
  --menu)      show_menu ;;
  *)
    if [[ -f "$ENV_FILE" ]] && [[ -x /usr/local/bin/titancore ]] && [[ -t 0 ]]; then
      show_menu
    else
      install_master
    fi
    ;;
esac

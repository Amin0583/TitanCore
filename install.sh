#!/usr/bin/env bash
set -euo pipefail

# TitanCore Fast Standalone Installer (Ubuntu / Debian — Native systemd, Zero Docker Build)
# Usage: bash <(curl -Ls https://raw.githubusercontent.com/Amin0583/TitanCore/main/install.sh)

REPO_SLUG="Amin0583/TitanCore"
REPO_URL="https://github.com/${REPO_SLUG}.git"
RELEASE_DL_BASE="https://github.com/${REPO_SLUG}/releases/latest/download"
INSTALL_DIR="/opt/titancore"
BIN_DIR="${INSTALL_DIR}/bin"
WEB_ROOT="${INSTALL_DIR}/web"
DATA_DIR="/var/lib/titancore"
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
  if ! command -v systemctl >/dev/null 2>&1; then
    log_error "systemd is required on this server."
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

choose_listen_port() {
  if [[ -n "${TITANCORE_PORT:-}" ]]; then
    echo "${TITANCORE_PORT}"
    return
  fi
  if command -v ss >/dev/null 2>&1; then
    if ! ss -tlnH 'sport = :80' 2>/dev/null | grep -q .; then
      echo "80"
      return
    fi
    echo "2053"
    return
  fi
  echo "80"
}

install_minimal_prerequisites() {
  log_info "Checking essential host tools (fast mode — no container builds)..."
  local missing=()
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  command -v openssl >/dev/null 2>&1 || missing+=(openssl)
  command -v tar >/dev/null 2>&1 || missing+=(tar)
  command -v ip >/dev/null 2>&1 || missing+=(iproute2)
  command -v iptables >/dev/null 2>&1 || missing+=(iptables)
  command -v ca-certificates >/dev/null 2>&1 || true

  if (( ${#missing[@]} > 0 )) && command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    log_info "Installing missing base tools: ${missing[*]}..."
    apt-get update -qq && apt-get install -y -qq "${missing[@]}" ca-certificates
  fi

  # Optional VPN tools (non-fatal if offline/DNS-throttled)
  if command -v apt-get >/dev/null 2>&1; then
    local vpn_pkgs=()
    command -v wg >/dev/null 2>&1 || vpn_pkgs+=(wireguard-tools)
    command -v openvpn >/dev/null 2>&1 || vpn_pkgs+=(openvpn)
    if (( ${#vpn_pkgs[@]} > 0 )); then
      export DEBIAN_FRONTEND=noninteractive
      (apt-get update -qq && apt-get install -y -qq "${vpn_pkgs[@]}") >/dev/null 2>&1 \
        || log_warn "Skipped optional apt packages (${vpn_pkgs[*]}); core panel install continues cleanly."
    fi
  fi

  mkdir -p /etc/sysctl.d
  cat > /etc/sysctl.d/99-titancore-forward.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
EOF
  sysctl --system >/dev/null 2>&1 || true
}

download_prebuilt_release() {
  local arch
  arch="$(detect_arch)"
  mkdir -p "$BIN_DIR" "$WEB_ROOT" /usr/local/bin

  log_info "Downloading prebuilt Linux (${arch}) release binaries from GitHub Releases..."
  local dl_ok=true
  if curl -fsSL --retry 3 --connect-timeout 10 "${RELEASE_DL_BASE}/titancore-api-linux-${arch}" -o "${BIN_DIR}/titancore-api.tmp" \
    && curl -fsSL --retry 3 --connect-timeout 10 "${RELEASE_DL_BASE}/titancore-portal-linux-${arch}" -o "${BIN_DIR}/titancore-portal.tmp" \
    && curl -fsSL --retry 3 --connect-timeout 10 "${RELEASE_DL_BASE}/titancore-agent-linux-${arch}" -o /usr/local/bin/titancore-agent.tmp \
    && curl -fsSL --retry 3 --connect-timeout 10 "${RELEASE_DL_BASE}/titancore-linux-${arch}" -o /usr/local/bin/titancore.tmp \
    && curl -fsSL --retry 3 --connect-timeout 10 "${RELEASE_DL_BASE}/titancore-web-dist.tar.gz" -o /tmp/titancore-web-dist.tar.gz; then
    mv "${BIN_DIR}/titancore-api.tmp" "${BIN_DIR}/titancore-api"
    mv "${BIN_DIR}/titancore-portal.tmp" "${BIN_DIR}/titancore-portal"
    mv /usr/local/bin/titancore-agent.tmp /usr/local/bin/titancore-agent
    mv /usr/local/bin/titancore.tmp /usr/local/bin/titancore
    chmod 755 "${BIN_DIR}/titancore-api" "${BIN_DIR}/titancore-portal" /usr/local/bin/titancore-agent /usr/local/bin/titancore
    rm -rf "${WEB_ROOT}/dist"
    tar -xzf /tmp/titancore-web-dist.tar.gz -C "$WEB_ROOT"
    rm -f /tmp/titancore-web-dist.tar.gz
    log_ok "Downloaded prebuilt binaries and web assets cleanly."
    return 0
  else
    rm -f "${BIN_DIR}"/*.tmp /usr/local/bin/*.tmp /tmp/titancore-web-dist.tar.gz
    dl_ok=false
  fi

  if [[ "$dl_ok" == false ]]; then
    if [[ -f "${INSTALL_DIR}/go.mod" ]] && command -v go >/dev/null 2>&1; then
      log_warn "GitHub Release assets unavailable; compiling locally using Go..."
      (cd "$INSTALL_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -ldflags="-s -w" -o "${BIN_DIR}/titancore-api" ./cmd/api)
      (cd "$INSTALL_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -ldflags="-s -w" -o "${BIN_DIR}/titancore-portal" ./cmd/portal)
      (cd "$INSTALL_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -ldflags="-s -w" -o /usr/local/bin/titancore-agent ./cmd/agent)
      (cd "$INSTALL_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -ldflags="-s -w" -o /usr/local/bin/titancore ./cmd/cli)
      chmod 755 "${BIN_DIR}/titancore-api" "${BIN_DIR}/titancore-portal" /usr/local/bin/titancore-agent /usr/local/bin/titancore
      return 0
    fi
    log_error "Could not download prebuilt GitHub Release assets from ${RELEASE_DL_BASE}."
    log_error "Ensure a release tag (e.g. v1.0.0) has been published at https://github.com/${REPO_SLUG}/releases"
    exit 1
  fi
}

generate_secrets_and_env() {
  mkdir -p "$ETC_DIR" "$DATA_DIR"
  chmod 700 "$ETC_DIR" "$DATA_DIR"

  if [[ ! -f "$ENV_FILE" ]]; then
    log_info "Generating strong random encryption keys & Super Admin credentials..."
    local port master_key jwt_sec portal_sec panel_path init_user init_pass public_ip base_url
    port="$(choose_listen_port)"
    master_key="$(openssl rand -hex 32)"
    jwt_sec="$(openssl rand -hex 32)"
    portal_sec="$(openssl rand -hex 32)"
    panel_path="/titan-$(openssl rand -hex 4)"
    init_user="admin_$(openssl rand -hex 3)"
    init_pass="Tc!$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)"
    public_ip="$(detect_public_ip)"
    if [[ "$port" == "80" ]]; then
      base_url="http://${public_ip}"
    else
      base_url="http://${public_ip}:${port}"
    fi

    printf '%s\n' "$master_key" > "${ETC_DIR}/master.key"
    chmod 600 "${ETC_DIR}/master.key"

    cat > "$ENV_FILE" <<EOF
TITANCORE_ADDR=:${port}
TITANCORE_GRPC_ADDR=:9443
TITANCORE_STATE_FILE=${DATA_DIR}/state.gob
TITANCORE_WEB_DIR=${WEB_ROOT}/dist
TITANCORE_PORTAL_URL=http://127.0.0.1:8090
TITANCORE_PORTAL_ADDR=127.0.0.1:8090
TITANCORE_MASTER_URL=http://127.0.0.1:${port}
TITANCORE_MASTER_KEY=${master_key}
TITANCORE_JWT_SECRET=${jwt_sec}
TITANCORE_PORTAL_SECRET=${portal_sec}
TITANCORE_PANEL_PATH=${panel_path}
TITANCORE_PUBLIC_URL=${base_url}
TITANCORE_WEBAUTHN_RPID=${public_ip}
TITANCORE_WEBAUTHN_ORIGINS=${base_url}
TITANCORE_INIT_USER=${init_user}
TITANCORE_INIT_PASS=${init_pass}
TITANCORE_HOST_IP=${public_ip}
EOF
    chmod 600 "$ENV_FILE"

    cat > "$CREDS_FILE" <<EOF
PANEL_URL=${base_url}${panel_path}
SECRET_PATH=${panel_path}
USERNAME=${init_user}
PASSWORD=${init_pass}
PORT=${port}
EOF
    chmod 600 "$CREDS_FILE"
  else
    log_info "Preserving existing secrets at ${ENV_FILE}."
  fi
}

install_systemd_units() {
  log_info "Configuring systemd services (titancore-api & isolated titancore-portal)..."
  cat > /etc/systemd/system/titancore-portal.service <<EOF
[Unit]
Description=TitanCore Isolated User Subscription Portal (Zero DB)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=nobody
Group=nogroup
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_DIR}/titancore-portal
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

  cat > /etc/systemd/system/titancore-api.service <<EOF
[Unit]
Description=TitanCore Master Control Plane API & Web Panel
After=network-online.target titancore-portal.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_DIR}/titancore-api
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable titancore-portal titancore-api >/dev/null 2>&1
  systemctl restart titancore-portal titancore-api
}

print_summary() {
  local panel_url="" secret_path="" username="" password="" port="80"
  if [[ -f "$CREDS_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CREDS_FILE"
    panel_url="${PANEL_URL:-}"
    secret_path="${SECRET_PATH:-}"
    username="${USERNAME:-}"
    password="${PASSWORD:-}"
    port="${PORT:-80}"
  elif [[ -f "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    secret_path="${TITANCORE_PANEL_PATH:-/}"
    panel_url="${TITANCORE_PUBLIC_URL:-http://127.0.0.1}${secret_path}"
    username="${TITANCORE_INIT_USER:-admin}"
    password="${TITANCORE_INIT_PASS:-(set previously)}"
    port="${TITANCORE_ADDR#:}"
  fi

  echo ""
  echo -e "${GREEN}============================================================${NC}"
  echo -e "${GREEN}          TitanCore Installation Complete!                  ${NC}"
  echo -e "${GREEN}============================================================${NC}"
  echo -e "  ${CYAN}Panel URL:${NC}     ${panel_url}"
  echo -e "  ${CYAN}Secret Path:${NC}   ${secret_path}"
  echo -e "  ${CYAN}Listen Port:${NC}   ${port}"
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
  install_minimal_prerequisites
  download_prebuilt_release
  generate_secrets_and_env
  install_systemd_units

  # shellcheck disable=SC1090
  source "$ENV_FILE"
  local check_port="${TITANCORE_ADDR#:}"
  log_info "Waiting for titancore-api health check on :${check_port}..."
  local i ok=0
  for i in $(seq 1 15); do
    if curl -fsSL "http://127.0.0.1:${check_port}/healthz" >/dev/null 2>&1; then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    log_warn "Service started; check 'titancore logs' if healthz is still initializing."
  fi

  print_summary
}

install_docker_mode() {
  require_root
  check_os
  install_minimal_prerequisites
  command -v git >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq git)
  command -v docker >/dev/null 2>&1 || curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker >/dev/null 2>&1 || true

  if [[ -d "${INSTALL_DIR}/.git" ]]; then
    git -C "$INSTALL_DIR" fetch --all --tags --prune
    git -C "$INSTALL_DIR" reset --hard "origin/${BRANCH}"
  else
    git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
  fi
  generate_secrets_and_env
  ln -sf "$ENV_FILE" "${INSTALL_DIR}/deploy/.env"
  docker compose --env-file "$ENV_FILE" -f "${INSTALL_DIR}/deploy/docker-compose.yml" up -d --build
  print_summary
}

upgrade_zero_downtime() {
  require_root
  if [[ -f /etc/systemd/system/titancore-api.service ]]; then
    download_prebuilt_release
    # RULES: Control plane restart ONLY; active VPN data plane remains connected.
    systemctl restart titancore-portal titancore-api
    log_ok "Zero-downtime control-plane upgrade complete (VPN tunnels untouched)."
  elif [[ -f "${INSTALL_DIR}/deploy/docker-compose.yml" ]] && command -v docker >/dev/null 2>&1; then
    docker compose --env-file "$ENV_FILE" -f "${INSTALL_DIR}/deploy/docker-compose.yml" \
      up -d --no-deps --build titancore-api titancore-portal titancore-web
    log_ok "Zero-downtime control-plane upgrade complete (VPN tunnels untouched)."
  else
    install_master
  fi
}

show_menu() {
  echo ""
  echo "=== TitanCore Management Menu ==="
  echo "1) Install / Repair Master Control Plane (Fast Native systemd)"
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
  --docker)    install_docker_mode ;;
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

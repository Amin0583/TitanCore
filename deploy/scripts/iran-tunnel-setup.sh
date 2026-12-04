#!/usr/bin/env bash
# =============================================================================
#  TitanCore — iran-tunnel-setup.sh
#  Lightweight iptables UDP+TCP port-range relay with explicit SSH lockout guard (RULES.md #5).
#
#  Usage:
#    sudo bash iran-tunnel-setup.sh --to FOREIGN_SERVER_IP [--ports 1194:3000]
#    sudo bash iran-tunnel-setup.sh --status | --uninstall
# =============================================================================
set -euo pipefail

TARGET=""
PORTS="1194:3000"
ACTION="install"

die()  { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[*] $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --to)        TARGET="${2:-}"; shift 2 ;;
    --ports)     PORTS="${2:-}"; shift 2 ;;
    --status)    ACTION="status"; shift ;;
    --uninstall) ACTION="uninstall"; shift ;;
    -h|--help)   sed -n '2,10p' "$0"; exit 0 ;;
    *)           die "unknown option: $1 (use --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo bash $0 ...)"

CONF=/etc/titancore-relay.conf
BIN=/usr/local/sbin/titancore-relay
UNIT=/etc/systemd/system/titancore-relay.service
SYSCTL=/etc/sysctl.d/99-titancore-relay.conf

if [ "$ACTION" = "status" ]; then
  [ -x "$BIN" ] || die "relay is not installed"
  exec "$BIN" status
fi

if [ "$ACTION" = "uninstall" ]; then
  [ -x "$BIN" ] && "$BIN" stop || true
  systemctl disable --now titancore-relay 2>/dev/null || true
  rm -f "$UNIT" "$CONF" "$BIN" "$SYSCTL"
  systemctl daemon-reload 2>/dev/null || true
  info "TitanCore relay removed."
  exit 0
fi

[ -n "$TARGET" ] || die "--to FOREIGN_SERVER_IP is required"
echo "$TARGET" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || die "--to must be a valid IPv4 address"
for o in $(echo "$TARGET" | tr '.' ' '); do [ "$o" -le 255 ] || die "invalid IPv4 octet in --to"; done

echo "$PORTS" | grep -Eq '^[0-9]+(:[0-9]+)?(,[0-9]+(:[0-9]+)?)*$' || die "--ports: invalid syntax (e.g. 1194:3000,8443)"
[ "$(echo "$PORTS" | tr ',' '\n' | wc -l)" -le 15 ] || die "--ports: maximum 15 multiport entries"

# RULES.md #5: Explicit SSH lockout guard (port 22 + active SSH_CONNECTION port)
SSH_PORT="$(echo "${SSH_CONNECTION:-}" | awk '{print $4}')"
for entry in $(echo "$PORTS" | tr ',' ' '); do
  lo="${entry%%:*}"
  hi="${entry##*:}"
  [ "$lo" -ge 1 ] && [ "$hi" -le 65535 ] && [ "$lo" -le "$hi" ] || die "--ports: invalid range '$entry'"
  if [ 22 -ge "$lo" ] && [ 22 -le "$hi" ]; then
    die "REFUSED: --ports includes SSH port 22 (would cause host lockout)"
  fi
  if [ -n "$SSH_PORT" ] && [ "$SSH_PORT" -ge "$lo" ] && [ "$SSH_PORT" -le "$hi" ]; then
    die "REFUSED: --ports includes active SSH_CONNECTION port $SSH_PORT"
  fi
done

if ! command -v iptables >/dev/null 2>&1; then
  command -v apt-get >/dev/null 2>&1 || die "iptables not installed"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables >/dev/null || die "failed to install iptables"
fi

if command -v ss >/dev/null 2>&1; then
  for entry in $(echo "$PORTS" | tr ',' ' '); do
    lo="${entry%%:*}"
    hi="${entry##*:}"
    ss -H -lntu 2>/dev/null | awk '{print $5}' | sed 's/.*://' | grep -E '^[0-9]+$' | sort -un | while read -r p; do
      if [ "$p" -ge "$lo" ] && [ "$p" -le "$hi" ]; then
        echo "WARNING: local service listening on port $p will be forwarded to $TARGET" >&2
      fi
    done
  done
fi

cat > "$BIN" <<'EOS'
#!/usr/bin/env bash
set -u
CONF=/etc/titancore-relay.conf
[ -f "$CONF" ] && . "$CONF"
: "${TARGET:=}" "${PORTS:=}"

stop() {
  for spec in "nat PREROUTING TC_TUN_PRE" "nat POSTROUTING TC_TUN_POST" "filter FORWARD TC_TUN_FWD"; do
    set -- $spec
    t=$1; parent=$2; chain=$3
    while iptables -t "$t" -D "$parent" -j "$chain" 2>/dev/null; do :; done
    iptables -t "$t" -F "$chain" 2>/dev/null || true
    iptables -t "$t" -X "$chain" 2>/dev/null || true
  done
}

start() {
  [ -n "$TARGET" ] && [ -n "$PORTS" ] || { echo "incomplete $CONF" >&2; exit 1; }
  echo 1 > /proc/sys/net/ipv4/ip_forward
  stop
  iptables -t nat -N TC_TUN_PRE
  iptables -t nat -N TC_TUN_POST
  iptables -t filter -N TC_TUN_FWD
  for proto in udp tcp; do
    iptables -t nat -A TC_TUN_PRE -p "$proto" -m multiport --dports "$PORTS" -j DNAT --to-destination "$TARGET"
    iptables -t nat -A TC_TUN_POST -d "$TARGET" -p "$proto" -m multiport --dports "$PORTS" -j MASQUERADE
    iptables -t filter -A TC_TUN_FWD -d "$TARGET" -p "$proto" -m multiport --dports "$PORTS" -j ACCEPT
  done
  iptables -t filter -A TC_TUN_FWD -s "$TARGET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -t nat -I PREROUTING 1 -j TC_TUN_PRE
  iptables -t nat -I POSTROUTING 1 -j TC_TUN_POST
  iptables -t filter -I FORWARD 1 -j TC_TUN_FWD
}

status() {
  echo "target=$TARGET ports=$PORTS ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
  iptables -t nat -L TC_TUN_PRE -n -v -x 2>/dev/null || echo "rules: inactive"
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  restart) start ;;
  status) status ;;
  *) echo "usage: titancore-relay start|stop|restart|status" >&2; exit 2 ;;
esac
EOS
chmod 755 "$BIN"
printf 'TARGET=%s\nPORTS=%s\n' "$TARGET" "$PORTS" > "$CONF"
chmod 644 "$CONF"
printf 'net.ipv4.ip_forward = 1\n' > "$SYSCTL"

cat > "$UNIT" <<EOF
[Unit]
Description=TitanCore iptables packet relay
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$BIN start
ExecStop=$BIN stop

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable titancore-relay >/dev/null 2>&1 || true
systemctl restart titancore-relay
info "Relay active: UDP/TCP $PORTS -> $TARGET (SSH ports guarded)"

# TitanCore — Multi-Node VPN Orchestration & Routing Control Plane

**TitanCore** is a high-performance, self-hosted, multi-node VPN control plane built in **Go**, **gRPC (mTLS)**, **PostgreSQL**, **Redis**, **sing-box**, and **React**. Designed for censored networks and multi-node infrastructure, it combines native **WireGuard**, **AmneziaWG**, and **OpenVPN** hosting with a unified **Policy-Based Routing (PBR) + sing-box Outbound Engine**, **Anti-DPI & Gaming Inter-Node Tunnels**, an isolated **Zero-DB User Subscription Portal**, **Dual-Account Reseller Wallets**, and full **Bilingual Persian (RTL / Jalali) & English (LTR)** UI support.

---

## Quick Install (Ubuntu / Debian)

Run as `root` (or via `sudo`) on a clean **Ubuntu 22.04+/Debian 12+** server:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Amin0583/TitanCore/main/install.sh)
```

The installer runs in **fast native `systemd` mode** (zero container builds, zero `go mod download` / `apk` / `npm` timeouts on VPS):
- Verifies root privileges and Debian/Ubuntu compatibility.
- Installs only missing minimal host tools (`curl`, `openssl`, `tar`, `iproute2`, `iptables`) and skips heavy container/image builds.
- Downloads prebuilt Linux `amd64`/`arm64` binaries (`titancore-api`, `titancore-portal`, `titancore-agent`, `titancore`) and bundled web UI assets from [`Amin0583/TitanCore` Releases](https://github.com/Amin0583/TitanCore/releases) (pass `--docker` if you prefer Docker Compose mode).
- Auto-provisions `Master-Node` with default direct server egress (no outbound/tunnel required to start) and persistent state storage (`/var/lib/titancore/state.gob`).
- Generates strong random encryption keys, JWT/HMAC secrets, secret admin URL path, and random Super Admin credentials in `/etc/titancore/` (`chmod 600`).
- Starts `titancore-api` and isolated `titancore-portal` via `systemd`, installs the global `/usr/local/bin/titancore` CLI, and prints your login URL, secret path, and credentials.

---

## Core Features

- **Multi-Protocol Multi-Node Orchestration:** Native **WireGuard**, **AmneziaWG** (`Jc/Jmin/Jmax/S1/S2/H1-H4` obfuscation), and **OpenVPN** (Shared & VIP modes, UDP/TCP, TLS-Crypt, per-user status enforcement) managed over **gRPC + mutual TLS** with kernel BBR/FQ-Codel tuning.
- **Unified Outbound & Routing Engine:** Import `.ovpn` (strict sanitizer + forced `route-nopull` + dedicated `tun-ob-*` PBR table + Kill-Switch), `.conf`/URI WireGuard/AmneziaWG (`Table = off` + `FwMark`), and proxy outbounds (**VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS5, HTTP, WARP**), outbound chaining with cycle detection, load-balancing pools, MikroTik-style named address lists, **Iran Direct** GeoIP/GeoSite rules, **Block QUIC**, and an interactive **React Flow Visual Routing Map**.
- **Two-Sided Inter-Node Tunnels:** Automated Normal/Reverse (IPv4 & IPv6) tunnels with **AmneziaWG, AmneziaWG+WSS (Cloudflare CDN), Spoof, ICMP, GOST, WaterWall, GRE, IP6GRE, IPIP**, Auto-Failover, periodic port/signature rotation, and Auto-MTU discovery.
- **Isolated User Subscription Portal (`titancore-portal`):** Unprivileged (`nobody` / read-only rootfs) service with zero direct DB access, serving `/sub/<TOKEN>` content negotiation (Browser Cyber-Tech Portal, `base64`, `Clash YAML`, `sing-box JSON`), self-service location selector with live pings, **MikroTik RouterOS v7 `.rsc` & OVPN bundles**, download password lockout, and reseller white-labeling.
- **Users, Guardrails & Golden Hours:** Multi-node quota/time limits, Speed/Burst caps (`tc` HTB/IFB), device limits, Fair Usage Policy (FUP), Time-of-Day scheduler, Golden Hours free-traffic multiplier, and reseller credit/quota wallets.
- **Observability, Security & Operations:** 1s WebSocket telemetry, User Health Score (0–100), 13-ISP Iran Quality Monitor, 31-Province Iran Map, Live Torch bandwidth inspector, Netwatch auto-failover/alerts, 2FA (TOTP) + Passkeys (WebAuthn), Telegram Management Bot, automated Let's Encrypt SSL, OpenAPI (`/api-docs`), scoped REST API keys (`tc_...`), outgoing webhooks, and portable IP-rewriting backups.

---

## `titancore` CLI Usage

```bash
titancore status                         # Show API health and container status
titancore logs [service]                 # View logs (titancore-api / titancore-portal / titancore-web / titancore-agent)
titancore doctor                         # Check Docker, WireGuard, OpenVPN, and sing-box readiness
titancore backup /var/backups/tc.tar.gz  # Create portable encrypted/checksummed backup archive
titancore restore <file> [new-host-ip]   # Restore backup and rewrite Master IP on migration
titancore update [stable|beta]           # Zero-downtime control-plane update (VPN tunnels untouched)
titancore restart                        # Zero-downtime control-plane restart
titancore reset-password <user> <pass>   # Reset an admin password safely
titancore uninstall                      # Stop/disable TitanCore services
```

---

<div dir="rtl" lang="fa">

## معرفی و نصب سریع (نسخه فارسی)

**تایتان‌کور (TitanCore)** یک پنل متن‌باز و قدرتمند برای مدیریت چندسروره VPN است که با **Go**، **gRPC mTLS**، **PostgreSQL**، **Redis**، **sing-box** و **React** توسعه داده شده و به‌صورت پیش‌فرض از **زبان فارسی (RTL کامل + تقویم جلالی)** و انگلیسی پشتیبانی می‌کند.

### دستور نصب تک‌خطی (Ubuntu / Debian)

روی یک سرور تمیز **اوبونتو ۲۲.۰۴+** یا **دبیان ۱۲+** با دسترسی `root` دستور زیر را اجرا کنید:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Amin0583/TitanCore/main/install.sh)
```

### امکانات کلیدی
- **مدیریت چندسروره و پروتکل‌ها:** WireGuard، AmneziaWG (ضد فیلترینگ پیشرفته) و OpenVPN (اشتراکی و اختصاصی) با ارتباط رمزنگاری‌شده mTLS.
- **موتور یکپارچه Outbound و مسیریابی:** ایمپورت فایل‌های `.ovpn` / `.zip` / سابسکریپشن، زنجیره‌سازی (Chaining)، استخرهای Load-Balancing، مسیریابی ایران‌دایرکت، مسدودسازی QUIC و **نقشه گرافیکی تعاملی**.
- **تانل دوطرفه بین سرورها (ایران ↔ خارج):** پشتیبانی از ۹ روش ضد فیلترینگ و گیمینگ (AmneziaWG+WSS، WaterWall، GOST، ICMP، Spoof، GRE، IPIP) همراه با Failover خودکار و چرخش پورت.
- **پورتال کاربری ایزوله (`/sub/<TOKEN>`):** صفحه اختصاصی کاربر با انتخابگر لوکیشن و پینگ لحظه‌ای، پشتیبانی از Hiddify/Clash/sing-box و خروجی یک‌کلیکی **میکروتیک RouterOS v7 (`.rsc`)**.
- **کیف پول ریسلر، مانیتورینگ و ربات تلگرام:** پایش کیفیت اپراتورهای ایران و نقشه ۳۱ استان، Live Torch، Netwatch، احراز هویت دو مرحله‌ای + Passkey، بکاپ‌گیری قابل مهاجرت (با تغییر خودکار IP) و آپدیت بدون قطعی (`titancore update`).

</div>

---

## License

Released under the [MIT License](LICENSE).
